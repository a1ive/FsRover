// SPDX-License-Identifier: GPL-3.0-or-later
#include "cert.h"

namespace cert
{
static void signer (report &r, location loc, view body, const std::vector<identity> &certs, unsigned depth)
{
	require (depth <= 4 && ++r.signers <= 256, RP_E_LIMIT);
	r.group ("Signer #" + to_string (r.signers));
	take (body, 2);
	auto sid = take (body);
	view issuer, serial;
	if (sid.tag == 0x30)
	{
		issuer = take (sid.body, 0x30).body;
		serial = only (sid.body, 2).body;
		r.text ("Signer Issuer", name (issuer));
		r.bytes ("Signer Serial", serial);
	}
	else
	{
		require (sid.tag == 0x80 && !sid.body.empty ());
		r.bytes ("Signer Key Identifier", sid.body);
	}
	unsigned matches = 0;
	for (auto &c : certs)
	{
		if (sid.tag == 0x80 ? sid.body == c.ski : issuer == c.issuer && serial == c.serial)
		{
			r.number ("Matching Certificate", c.index);
			r.text ("Signer Subject", c.name);
			++matches;
		}
	}
	if (matches != 1)
		r.text ("Signer Match", matches ? "Ambiguous" : "No exact embedded match", true);
	r.text ("Signer Digest Algorithm", algorithm (body));
	if (next (body, 0xa0))
	{
		auto attributes = take (body).body;
		while (!attributes.empty ())
		{
			auto a = take (attributes, 0x30).body;
			auto key = oid (a);
			auto values = only (a, 0x31).body;
			if (key == "1.2.840.113549.1.9.5")
				r.time ("Signing Time (claimed)", utc (take (values)));
			else if (key == "1.2.840.113549.1.9.4")
				r.bytes ("Signed Attribute Digest", only (values, 4).body);
		}
	}
	r.text ("Signer Signature Algorithm", algorithm (body));
	auto sig = take (body, 4);
	r.link ("Signature Bytes", loc, sig.body);
	if (!body.empty ())
	{
		auto attributes = only (body, 0xa1).body;
		while (!attributes.empty ())
		{
			auto a = take (attributes, 0x30).body;
			auto key = oid (a);
			auto values = only (a, 0x31).body;
			bool counter = key == "1.2.840.113549.1.9.6";
			bool nested = key == "1.3.6.1.4.1.311.2.4.1";
			bool timestamp = key == "1.3.6.1.4.1.311.3.3.1" || key == "1.2.840.113549.1.9.16.2.14";
			if (!counter && !nested && !timestamp)
			{
				r.text ("Unsigned Attribute OID", key);
				continue;
			}
			while (!values.empty ())
			{
				auto value = take (values, 0x30);
				r.group (counter ? "Countersignature" : nested ? "Nested Signature" : "Timestamp Token");
				if (counter)
					signer (r, loc, value.body, certs, depth + 1);
				else
					signed_data (r, loc, value.raw, depth + 1);
				r.end ();
			}
		}
	}
	r.end ();
}

static void content_info (report &r, view content)
{
	auto type = oid (content);
	r.text ("Content OID", type);
	if (content.empty ())
	{
		r.text ("Content", "Detached or absent");
		return;
	}
	auto data = only (content, 0xa0).body;
	if (next (data, 4))
		data = only (data, 4).body;
	if (type == "1.3.6.1.4.1.311.2.1.4")
	{
		auto indirect = only (data, 0x30).body;
		take (indirect, 0x30);
		auto digest = only (indirect, 0x30).body;
		r.text ("File Digest Algorithm", algorithm (digest));
		r.bytes ("File Digest (claimed)", only (digest, 4).body);
	}
	else if (type == "1.2.840.113549.1.9.16.1.4")
	{
		auto info = only (data, 0x30).body;
		take (info, 2);
		r.text ("Timestamp Policy", oid (info));
		auto imprint = take (info, 0x30).body;
		r.text ("Imprint Algorithm", algorithm (imprint));
		r.bytes ("Message Imprint", only (imprint, 4).body);
		take (info, 2);
		r.time ("Timestamp (unverified)", utc (take (info, 24)));
	}
}

void signed_data (report &r, location loc, view der, unsigned depth)
{
	require (depth <= 4 && ++r.messages <= 256, RP_E_LIMIT);
	auto outer = only (der, 0x30).body;
	require (oid (outer) == "1.2.840.113549.1.7.2", RP_E_UNSUPPORTED);
	auto data = only (only (outer, 0xa0).body, 0x30).body;
	native_signed (der);
	r.link ("SignedData Container", loc, der);
	take (data, 2);
	auto algorithms = take (data, 0x31).body;
	while (!algorithms.empty ())
		r.text ("Digest Algorithm", algorithm (algorithms));
	content_info (r, take (data, 0x30).body);
	std::vector<identity> certs;
	if (next (data, 0xa0))
	{
		auto list = take (data).body;
		while (!list.empty ())
		{
			auto value = take (list);
			if (value.tag == 0x30)
				certs.push_back (certificate (r, loc, value.raw));
			else
				r.text ("Certificate Choice", "Non-X.509 entry skipped", true);
		}
	}
	r.number ("Embedded Certificates", certs.size ());
	relationships (r, certs);
	if (next (data, 0xa1))
		take (data);
	auto signers = only (data, 0x31).body;
	unsigned count = 0;
	while (!signers.empty ())
	{
		++count;
		signer (r, loc, take (signers, 0x30).body, certs, depth);
	}
	r.number ("Signer Count", count);
}
}
