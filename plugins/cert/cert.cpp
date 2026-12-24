// SPDX-License-Identifier: GPL-3.0-or-later
#define RP_BUILD_PLUGIN
#include "cert.h"
#include "../common/pe_image.h"
#include <cstring>
#include <new>

struct rp_module_impl
{
	const rp_host_api *host;
};

namespace cert
{
static string decode (view input, size_t limit)
{
	constexpr view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	uint32_t bits = 0;
	unsigned have = 0, padding = 0;
	string out;
	for (char c : input)
	{
		if (c == ' ' || c == '\r' || c == '\n' || c == '\t')
			continue;
		if (c == '=')
		{
			require (++padding <= 2);
			continue;
		}
		auto code = alphabet.find (c);
		require (!padding && code != view::npos);
		bits = (bits << 6) | unsigned (code);
		have += 6;
		if (have >= 8)
		{
			have -= 8;
			require (out.size () < limit, RP_E_LIMIT);
			out += char ((bits >> have) & 255);
		}
	}
	require (!out.empty () && have == padding * 2 && !(bits & ((1u << have) - 1)));
	return out;
}

static void standalone (report &r, view file, bool pkcs)
{
	std::vector<identity> ids;
	if (next (file, 0x30) && file.size () >= 2 && (byte (file, 1) >= 128 || next (file.substr (2), pkcs ? 6 : 0x30)))
	{
		r.text ("Format", pkcs ? "PKCS#7 / CMS" : "X.509 DER");
		if (pkcs)
			signed_data (r, { file, 0 }, file);
		else
			certificate (r, { file, 0 }, file);
		return;
	}
	r.text ("Format", "PEM");
	// Keep decoded storage stable until all issuer comparisons have finished.
	std::vector<string> buffers;
	buffers.reserve (256);
	size_t pos = 0;
	unsigned blocks = 0, skipped = 0;
	while ((pos = file.find ("-----BEGIN ", pos)) != view::npos)
	{
		r.poll ();
		require (++blocks <= 512, RP_E_LIMIT);
		auto start = pos + 11;
		auto stop = file.find ("-----", start);
		require (stop != view::npos && stop > start && stop - start <= 64);
		view label = file.substr (start, stop - start);
		string marker = "-----END " + string (label) + "-----";
		size_t end = file.find (marker, stop + 5);
		require (end != view::npos);
		auto payload = file.substr (stop + 5, end - stop - 5);
		require (payload.find ("-----BEGIN ") == view::npos);
		auto offset = pos;
		pos = end + marker.size ();
		if (pkcs ? (label != "PKCS7" && label != "CMS") : label != "CERTIFICATE")
		{
			++skipped;
			continue;
		}
		require (buffers.size () < 256, RP_E_LIMIT);
		auto &der = buffers.emplace_back (decode (payload, pkcs ? max_input : mib));
		location loc { der, offset, pos - offset };
		r.group ("PEM Block #" + to_string (blocks));
		r.range ("PEM Range", offset, pos - offset);
		if (pkcs)
			signed_data (r, loc, der);
		else
			ids.push_back (certificate (r, loc, der));
		r.end ();
	}
	require (!buffers.empty (), RP_E_UNSUPPORTED);
	if (skipped)
		r.text ("Skipped PEM blocks (including any keys)", to_string (skipped), true);
	relationships (r, ids);
}

static void authenticode (report &r, image &im)
{
	check (parse (&im));
	r.text ("Format", "PE Authenticode");
	uint64_t offset = 0, size = 0;
	if (im.directories > 4)
	{
		unsigned pos = im.fixed + 32;
		offset = le32 (im.optional + pos);
		size = le32 (im.optional + pos + 4);
		r.range ("Security Directory", im.pe + 24 + pos, 8);
	}
	if (!offset && !size)
	{
		r.text ("Certificate Table", "No embedded certificate table");
		return;
	}
	require (size <= max_input, RP_E_LIMIT);
	require (offset >= le32 (im.optional + 60) && !(offset & 7) && size >= 8
		&& offset + size <= im.info.size);
	for (unsigned i = 0; i < im.sections; ++i)
	{
		auto s = im.entries + i * 40;
		uint64_t from = le32 (s + 20), len = le32 (s + 16);
		require (!len || offset + size <= from || offset >= from + len);
	}
	r.range ("Certificate Table", offset, size);
	string table (size_t (size), '\0');
	check (read_exact (&im, offset, reinterpret_cast<uint8_t *> (table.data ()), uint32_t (size)));
	unsigned count = 0;
	for (view rows = table; !rows.empty (); )
	{
		require (++count <= 32, RP_E_LIMIT);
		require (rows.size () >= 8);
		auto data = reinterpret_cast<const uint8_t *> (rows.data ());
		uint64_t length = le32 (data), step = (length + 7) & ~uint64_t (7);
		unsigned revision = le16 (data + 4), kind = le16 (data + 6);
		require (length >= 8 && step <= rows.size ());
		r.group ("WIN_CERTIFICATE #" + to_string (count));
		r.range ("Record", offset, length);
		r.number ("Revision", revision);
		r.number ("Certificate Type", kind);
		auto payload = rows.substr (8, size_t (length - 8));
		if ((revision == 0x200 || revision == 0x100) && kind == 2)
		{
			auto der = take (payload, 0x30);
			require (step - length + payload.size () <= 7
				&& payload.find_first_not_of ('\0') == view::npos);
			require (rows.substr (size_t (length), size_t (step - length)).find_first_not_of ('\0') == view::npos);
			signed_data (r, { der.raw, offset + 8 }, der.raw);
		}
		else
			r.text ("Decoding", "Unsupported revision or certificate type", true);
		r.end ();
		rows.remove_prefix (size_t (step));
		offset += step;
	}
	r.number ("Table Entries", count);
}

static string read_file (report &r, image &im)
{
	auto size = im.info.size;
	require (size == RP_UNKNOWN || size <= max_input, RP_E_LIMIT);
	string data;
	while (data.size () < size)
	{
		r.poll ();
		auto offset = data.size ();
		uint32_t n = uint32_t (std::min<uint64_t> ({ size - offset, max_input + 1 - offset,
			im.info.max_read, 65536 }));
		data.resize (offset + n);
		uint32_t got = 0;
		check (im.host->streams->read_at (im.stream, im.job, offset, data.data () + offset, n, &got));
		require (got <= n && (got || size == RP_UNKNOWN), RP_E_IO);
		data.resize (offset + got);
		require (data.size () <= max_input, RP_E_LIMIT);
		if (!got)
			break;
	}
	return data;
}

static rp_status RP_CALL inspect (rp_module mod, const char *id, rp_job job, rp_stream stream, rp_report out)
{
	auto host = mod->host;
	if (!id || !host->streams || !host->reports)
		return RP_E_UNSUPPORTED;
	try
	{
		image im {};
		im.host = host;
		im.stream = stream;
		im.job = job;
		im.info.struct_size = sizeof (im.info);
		im.info.abi_version = RP_ABI_1_0;
		check (host->streams->get_info (stream, &im.info));
		require (RP_VALID_OUTPUT (im.info, RP_STREAM_INFO_V1_0_SIZE, RP_ABI_1_0, RP_ABI_1_0)
			&& im.info.max_read, RP_E_ABI);
		report r { host, job, out };
		r.group ("Certificate Inspector");
		r.text ("Verification", "Not performed");
		if (view (id) == "authenticode")
			authenticode (r, im);
		else
		{
			require (view (id) == "pkcs7" || view (id) == "x509", RP_E_UNSUPPORTED);
			standalone (r, read_file (r, im), view (id) == "pkcs7");
		}
		r.number ("Total Certificates", r.certificates);
		r.end ();
		r.poll ();
		return RP_OK;
	}
	catch (rp_status error)
	{
		if (error == RP_E_CORRUPT)
			host->jobs->error (job, "Malformed certificate, signed message or PE table.");
		else if (error == RP_E_LIMIT)
			host->jobs->error (job, "Certificate inspector resource limit exceeded.");
		else if (error == RP_E_UNSUPPORTED)
			host->jobs->error (job, "No matching certificate or signature format.");
		return error;
	}
	catch (const std::bad_alloc &) { return RP_E_NOMEM; }
	catch (...) { return RP_E_INTERNAL; }
}

static rp_status RP_CALL probe (rp_module, const char *id, const rp_probe_input *in, uint32_t *score)
{
	if (!RP_HAS (in, rp_probe_input, prefix_size, RP_ABI_1_0) || !score)
		return RP_E_INVALID;
	*score = 0;
	if (!in->prefix_size)
		return RP_OK;
	if (!in->prefix || !id)
		return RP_E_INVALID;
	view b { reinterpret_cast<const char *> (in->prefix), in->prefix_size };
	bool pkcs = view (id) == "pkcs7";
	if (view (id) == "authenticode")
		*score = b.starts_with ("MZ") ? 80 : 0;
	else if (next (b, 0x30) && b.size () >= 2 && (byte (b, 1) >= 128 || next (b.substr (2), pkcs ? 6 : 0x30)))
	{
		size_t head = 2 + (byte (b, 1) < 128 ? 0 : byte (b, 1) - 128);
		if (head <= 6 && head < b.size ())
		{
			auto first = b.substr (head);
			if (pkcs ? first.starts_with ("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02") : next (first, 0x30))
				*score = 80;
		}
	}
	else if (b.find ("-----BEGIN ") != view::npos)
		*score = 50; // A key or comment can precede the first certificate.
	else if (in->prefix_size < in->size && (in->size == RP_UNKNOWN || in->size <= max_input))
		*score = 1; // A PEM marker may straddle or follow the probe prefix.
	return RP_OK;
}

static const rp_inspector_api api { sizeof (api), RP_ABI_1_0, inspect };
static const rp_handler handlers[] = {
	{ sizeof (rp_handler), RP_ABI_1_0, "x509", "X.509 Certificates", RP_INSPECTOR, probe, nullptr, &api, nullptr, nullptr },
	{ sizeof (rp_handler), RP_ABI_1_0, "pkcs7", "PKCS#7 and CMS", RP_INSPECTOR, probe, nullptr, &api, nullptr, nullptr },
	{ sizeof (rp_handler), RP_ABI_1_0, "authenticode", "PE Authenticode", RP_INSPECTOR, probe, nullptr, &api, nullptr, nullptr }
};

static rp_status RP_CALL get_handler (rp_module, uint32_t i, const rp_handler **out)
{
	if (!out || i >= std::size (handlers))
		return RP_E_INVALID;
	*out = &handlers[i];
	return RP_OK;
}

static void RP_CALL shutdown_plugin (rp_module m) { delete m; }
}

RP_EXPORT rp_status RP_CALL
rover_plugin_init (uint32_t abi, const rp_host_api *host, rp_plugin_api *out)
{
	if (!RP_SUPPORTS (abi, RP_ABI_1_0) || !RP_HAS (host, rp_host_api, devices, RP_ABI_1_0)
		|| !RP_HAS (out, rp_plugin_api, shutdown, RP_ABI_1_0)
		|| !RP_HAS (host->jobs, rp_job_api, error, RP_ABI_1_0)
		|| !host->jobs->cancelled || !host->jobs->error)
		return RP_E_ABI;
	if (host->streams && (!RP_HAS (host->streams, rp_stream_api, release, RP_ABI_1_0)
		|| !host->streams->get_info || !host->streams->read_at))
		return RP_E_ABI;
	if (host->reports && (!RP_HAS (host->reports, rp_report_api, end_table, RP_ABI_1_0)
		|| !host->reports->begin_group || !host->reports->field || !host->reports->end_group))
		return RP_E_ABI;
	auto m = new (std::nothrow) rp_module_impl { host };
	if (!m)
		return RP_E_NOMEM;
	const rp_plugin_api result { RP_PLUGIN_API_V1_0_SIZE, RP_ABI_1_0, "org.fsrover.cert", "Certificate Inspector", "1.0.0",
		"FsRover", "Offline X.509, PKCS#7 and Authenticode metadata", RP_CAP_INSPECTOR,
		m, uint32_t (std::size (cert::handlers)), cert::get_handler, cert::shutdown_plugin };
	std::memcpy (out, &result, result.struct_size);
	return RP_OK;
}
