// SPDX-License-Identifier: GPL-3.0-or-later
#include "cert.h"
#include <chrono>
#include <ctime>

namespace cert
{
string oid (view &input)
{
	auto b = take (input, 6).body;
	require (!b.empty () && b.size () <= 128);
	string s;
	while (!b.empty ())
	{
		uint64_t v = 0;
		unsigned c;
		require (byte (b) != 128);
		do
		{
			c = byte (b);
			b.remove_prefix (1);
			require (v <= UINT64_MAX >> 7);
			v = (v << 7) | (c & 127);
		} while (c & 128);
		if (s.empty ())
		{
			unsigned root = v < 40 ? 0 : v < 80 ? 1 : 2;
			s = to_string (root);
			v -= root * 40;
		}
		s += '.' + to_string (v);
	}
	return s;
}

static string describe (const string &id)
{
	static constexpr struct { const char *id, *label; } names[] = {
		{ "1.2.840.113549.1.1.1", "RSA" }, { "1.2.840.113549.1.1.5", "SHA1-RSA" },
		{ "1.2.840.113549.1.1.10", "RSA-PSS" }, { "1.2.840.113549.1.1.11", "SHA256-RSA" },
		{ "1.2.840.113549.1.1.12", "SHA384-RSA" }, { "1.2.840.113549.1.1.13", "SHA512-RSA" },
		{ "1.2.840.10045.2.1", "EC" }, { "1.2.840.10045.4.3.2", "ECDSA-SHA256" },
		{ "1.2.840.10045.4.3.3", "ECDSA-SHA384" }, { "1.2.840.10045.4.3.4", "ECDSA-SHA512" },
		{ "1.3.101.112", "Ed25519" }, { "1.3.101.113", "Ed448" },
		{ "1.3.14.3.2.26", "SHA-1" }, { "2.16.840.1.101.3.4.2.1", "SHA-256" },
		{ "2.16.840.1.101.3.4.2.2", "SHA-384" }, { "2.16.840.1.101.3.4.2.3", "SHA-512" },
		{ "1.2.840.10045.3.1.7", "P-256" }, { "1.3.132.0.34", "P-384" },
		{ "1.3.132.0.35", "P-521" }, { "1.3.132.0.10", "secp256k1" },
		{ "1.3.6.1.5.5.7.3.1", "Server Authentication" }, { "1.3.6.1.5.5.7.3.2", "Client Authentication" },
		{ "1.3.6.1.5.5.7.3.3", "Code Signing" }, { "1.3.6.1.5.5.7.3.4", "Email Protection" },
		{ "1.3.6.1.5.5.7.3.8", "Time Stamping" }, { "1.3.6.1.5.5.7.3.9", "OCSP Signing" },
		{ "1.3.6.1.5.5.7.48.1", "OCSP" }, { "1.3.6.1.5.5.7.48.2", "CA Issuers" }
	};
	for (auto &n : names)
		if (id == n.id)
			return string (n.label) + " (" + id + ")";
	return id;
}

string algorithm (view &input)
{
	auto b = take (input, 0x30).body;
	return describe (oid (b));
}

int64_t utc (item t)
{
	using namespace std::chrono;
	auto b = t.body;
	require (t.tag == 23 || t.tag == 24);
	auto digits = [&] (int n)
	{
		int v = 0;
		while (n--)
		{
			unsigned c = byte (b);
			require (c >= '0' && c <= '9');
			v = v * 10 + c - '0';
			b.remove_prefix (1);
		}
		return v;
	};
	int y = digits (t.tag == 23 ? 2 : 4);
	if (t.tag == 23)
		y += y < 50 ? 2000 : 1900;
	int m = digits (2), d = digits (2), h = digits (2), min = digits (2), s = digits (2);
	year_month_day day_value = year (y) / m / d;
	if (t.tag == 24 && b.starts_with ('.'))
	{
		b.remove_prefix (1);
		do { digits (1); } while (b.size () > 1);
	}
	require (day_value.ok () && y && h < 24 && min < 60 && s < 60 && b == "Z");
	return (sys_days (day_value) + hours (h) + minutes (min) + seconds (s)).time_since_epoch ().count ();
}

static string escaped (view b, bool utf8 = false)
{
	string s;
	for (unsigned char c : b)
	{
		if (c < 32 || c == 127 || (!utf8 && c >= 128))
			s += "\\x" + hex ({ reinterpret_cast<const char *> (&c), 1 });
		else
		{
			if (c == '\\' || c == ',' || c == '+' || c == '=')
				s += '\\';
			s += char (c);
		}
	}
	return s;
}

static string attribute (item a)
{
	if (a.tag != 30)
		return escaped (a.body, a.tag == 12);
	string s;
	for (size_t i = 0; i < a.body.size (); i += 2)
	{
		unsigned v = byte (a.body, i) * 256 + byte (a.body, i + 1);
		require (v < 0xd800 || v > 0xdfff);
		if (v < 128)
			s += char (v);
		else
		{
			if (v >= 2048)
			{
				s += char (0xe0 | (v >> 12));
				s += char (0x80 | ((v >> 6) & 63));
			}
			else
				s += char (0xc0 | (v >> 6));
			s += char (0x80 | (v & 63));
		}
	}
	return escaped (s, true);
}

string name (view dn, report *r)
{
	string text;
	unsigned count = 0;
	while (!dn.empty ())
	{
		auto set = take (dn, 0x31).body;
		require (!set.empty ());
		bool first = true;
		while (!set.empty ())
		{
			require (++count <= 256, RP_E_LIMIT);
			auto field = take (set, 0x30).body;
			string id = oid (field);
			static constexpr struct { const char *oid, *label; } attributes[] = {
				{ "2.5.4.3", "CN" }, { "2.5.4.6", "C" }, { "2.5.4.7", "L" },
				{ "2.5.4.8", "ST" }, { "2.5.4.10", "O" }, { "2.5.4.11", "OU" },
				{ "1.2.840.113549.1.9.1", "Email" }, { "2.5.4.5", "Serial" }
			};
			for (auto &a : attributes)
				if (id == a.oid)
					id = a.label;
			auto value = attribute (take (field));
			require (field.empty ());
			if (r)
				r->text (id.c_str (), value);
			if (!text.empty ())
				text += first ? ", " : " + ";
			first = false;
			text += id + "=" + value;
			require (text.size () <= 65536, RP_E_LIMIT);
		}
	}
	return text;
}

static void general_name (report &r, item v)
{
	auto b = v.body;
	switch (v.tag)
	{
	case 0x81: r.text ("Email", escaped (b)); break;
	case 0x82: r.text ("DNS", escaped (b)); break;
	case 0x86: r.text ("URI", escaped (b)); break;
	case 0x87:
	{
		require (b.size () == 4 || b.size () == 16);
		string address;
		bool v4 = b.size () == 4;
		for (size_t i = 0; i < b.size (); i += v4 ? 1 : 2)
		{
			if (i)
				address += v4 ? '.' : ':';
			address += v4 ? to_string (byte (b, i)) : hex (b.substr (i, 2));
		}
		r.text ("IP", address);
		break;
	}
	case 0xa4: r.text ("Directory Name", name (only (b, 0x30).body)); break;
	default: r.bytes ("General Name", v.raw); break;
	}
}

static string extension_name (const string &key)
{
	if (key == "2.5.29.19") return "Basic Constraints";
	if (key == "2.5.29.15") return "Key Usage";
	if (key == "2.5.29.37") return "Extended Key Usage";
	if (key == "2.5.29.17") return "Subject Alternative Name";
	if (key == "2.5.29.14") return "Subject Key Identifier";
	if (key == "2.5.29.35") return "Authority Key Identifier";
	if (key == "1.3.6.1.5.5.7.1.1") return "Authority Information Access";
	if (key == "2.5.29.31") return "CRL Distribution Points";
	return key;
}

static void extension (report &r, const string &key, view b, bool critical, identity &id)
{
	if (key == "2.5.29.19")
	{
		b = only (b, 0x30).body;
		r.text ("Basic Constraints", next (b, 1) && byte (take (b).body) ? "CA" : "End Entity");
		if (next (b, 2))
		{
			auto n = take (b).body;
			require (!n.empty () && n.size () <= 8 && byte (n) < 128);
			uint64_t len = 0;
			for (unsigned char c : n)
				len = len * 256 + c;
			r.number ("Path Length", len);
		}
		require (b.empty ());
	}
	else if (key == "2.5.29.15")
	{
		b = only (b, 3).body;
		require (byte (b) < 8 && b.size () >= 2);
		static constexpr const char *usage[] = { "Digital Signature", "Content Commitment",
			"Key Encipherment", "Data Encipherment", "Key Agreement", "Certificate Signing",
			"CRL Signing", "Encipher Only", "Decipher Only" };
		for (unsigned i = 0; i < 9 && i < (b.size () - 1) * 8 - byte (b); ++i)
			if (byte (b, 1 + i / 8) & (128 >> (i % 8)))
				r.text ("Key Usage", usage[i]);
	}
	else if (key == "2.5.29.37")
	{
		b = only (b, 0x30).body;
		while (!b.empty ())
			r.text ("Extended Key Usage", describe (oid (b)));
	}
	else if (key == "2.5.29.17")
	{
		r.text ("Extension", "Subject Alternative Name");
		b = only (b, 0x30).body;
		while (!b.empty ())
			general_name (r, take (b));
	}
	else if (key == "2.5.29.14")
		r.bytes ("Subject Key Identifier", id.ski = only (b, 4).body);
	else if (key == "2.5.29.35")
	{
		b = only (b, 0x30).body;
		if (next (b, 0x80))
			r.bytes ("Authority Key Identifier", id.aki = take (b).body);
		if (!b.empty ())
			r.bytes ("Authority Issuer and Serial", b);
	}
	else if (key == "1.3.6.1.5.5.7.1.1")
	{
		r.text ("Extension", "Authority Information Access");
		b = only (b, 0x30).body;
		while (!b.empty ())
		{
			auto a = take (b, 0x30).body;
			r.text ("Access Method", describe (oid (a)));
			general_name (r, take (a));
			require (a.empty ());
		}
	}
	else if (key == "2.5.29.31")
	{
		r.text ("Extension", "CRL Distribution Points");
		b = only (b, 0x30).body;
		while (!b.empty ())
		{
			auto dp = take (b, 0x30).body;
			if (next (dp, 0xa0))
			{
				auto point = take (dp).body;
				if (next (point, 0xa0))
				{
					auto names = only (point, 0xa0).body;
					while (!names.empty ())
						general_name (r, take (names));
				}
				else
					r.bytes ("Relative Name", point);
			}
			if (!dp.empty ())
				r.bytes ("Additional Fields", dp);
		}
	}
	else
	{
		r.text ("Decoding", "Unknown extension", critical);
		r.bytes ("Raw Extension (first 256 bytes)", b.substr (0, 256));
	}
}

static void public_key (report &r, view spki)
{
	auto alg = take (spki, 0x30).body;
	auto key = only (spki, 3).body;
	require (byte (key) <= 7);
	key.remove_prefix (1);
	auto id = oid (alg);
	r.text ("Algorithm", describe (id));
	if (id == "1.2.840.113549.1.1.1" || id == "1.2.840.113549.1.1.10")
	{
		auto rsa = only (key, 0x30).body;
		auto mod = take (rsa, 2).body;
		while (byte (mod) == 0)
			mod.remove_prefix (1);
		size_t bits = mod.size () * 8;
		for (unsigned v = byte (mod); v < 128; v *= 2)
			--bits;
		r.number ("Key Bits", bits);
	}
	else if (id == "1.2.840.10045.2.1" && next (alg, 6))
	{
		auto curve = oid (alg);
		r.text ("Curve", describe (curve));
		if (curve == "1.2.840.10045.3.1.7" || curve == "1.3.132.0.10")
			r.number ("Key Bits", 256);
		else if (curve == "1.3.132.0.34" || curve == "1.3.132.0.35")
			r.number ("Key Bits", curve == "1.3.132.0.34" ? 384 : 521);
	}
	else
		r.number ("Encoded Key Bytes", key.size ());
}

identity certificate (report &r, location loc, view der)
{
	require (der.size () <= mib && ++r.certificates <= 256, RP_E_LIMIT);
	identity id {};
	id.index = r.certificates;
	r.group ("Certificate #" + to_string (id.index));
	r.group ("Fingerprints");
	native_certificate (r, der);
	r.end ();
	auto cert = only (der, 0x30).body;
	auto tbs = take (cert, 0x30).body;
	unsigned version = 1;
	if (next (tbs, 0xa0))
	{
		auto encoded = only (take (tbs).body, 2).body;
		require (encoded.size () == 1 && byte (encoded) <= 2);
		version += byte (encoded);
	}
	id.serial = take (tbs, 2).body;
	require (!id.serial.empty ());
	auto inner = take (tbs, 0x30);
	id.issuer = take (tbs, 0x30).body;
	auto valid = take (tbs, 0x30).body;
	auto from = utc (take (valid)), until = utc (take (valid));
	require (valid.empty ());
	id.subject = take (tbs, 0x30).body;
	id.name = name (id.subject);
	auto spki = take (tbs, 0x30);
	r.text ("Subject", id.name);
	r.text ("Issuer", name (id.issuer));
	r.number ("Version", version);
	r.bytes ("Serial Number", id.serial.size () > 1 && !byte (id.serial) ? id.serial.substr (1) : id.serial);
	r.time ("Not Before", from);
	r.time ("Not After", until);
	int64_t now = std::time (nullptr);
	r.text ("Validity (host clock)", until < from ? "Inverted interval" : now < from ?
		"Not yet valid" : now > until ? "Expired" : "Within date range", now < from || now > until);
	r.link ("Certificate DER", loc, der);
	r.group ("Subject Attributes");
	name (id.subject, &r);
	r.end ();
	r.group ("Issuer Attributes");
	name (id.issuer, &r);
	r.end ();
	r.group ("Public Key");
	public_key (r, spki.body);
	r.link ("SubjectPublicKeyInfo", loc, spki.raw);
	r.end ();
	r.group ("Signature");
	auto alg = take (cert, 0x30);
	auto fields = alg.body;
	r.text ("Algorithm", describe (oid (fields)));
	if (inner.raw != alg.raw)
		r.text ("Algorithm identifiers", "Outer and TBS identifiers differ", true);
	if (!fields.empty ())
		r.bytes ("Parameters", fields);
	auto sig = only (cert, 3).body;
	require (byte (sig) == 0);
	r.bytes ("Signature Value", sig.substr (1));
	r.link ("Signature Bytes", loc, sig.substr (1));
	r.end ();
	for (unsigned tag : { 0x81u, 0x82u })
		if (next (tbs, tag))
			take (tbs);
	if (!tbs.empty ())
	{
		auto extensions = only (only (tbs, 0xa3).body, 0x30).body;
		unsigned count = 0;
		r.group ("Extensions");
		while (!extensions.empty ())
		{
			require (++count <= 256, RP_E_LIMIT);
			auto ext = take (extensions, 0x30);
			string key = oid (ext.body);
			bool critical = false;
			if (next (ext.body, 1))
			{
				auto flag = take (ext.body).body;
				require (flag.size () == 1 && (byte (flag) == 0 || byte (flag) == 255));
				critical = byte (flag) != 0;
			}
			auto value = only (ext.body, 4);
			auto label = extension_name (key);
			r.text (critical ? "Critical Extension" : "Extension", label);
			r.group (label);
			r.text ("OID", key);
			r.text ("Critical", critical ? "Yes" : "No");
			r.link ("Extension DER", loc, ext.raw);
			extension (r, key, value.body, critical, id);
			r.end ();
		}
		r.end ();
	}
	r.end ();
	return id;
}

void relationships (report &r, const std::vector<identity> &list)
{
	if (list.size () < 2)
		return;
	bool found = false;
	r.group ("Possible issuers (inferred, unverified)");
	for (auto &a : list)
	{
		r.poll ();
		for (auto &b : list)
			if (a.index != b.index && !a.issuer.empty () && a.issuer == b.subject
				&& (a.aki.empty () || b.ski.empty () || a.aki == b.ski))
			{
				found = true;
				r.text (("Certificate #" + to_string (a.index)).c_str (), "Certificate #" + to_string (b.index));
			}
	}
	if (!found)
		r.text ("Issuer candidates", "No matching names and key identifiers");
	r.end ();
}
}
