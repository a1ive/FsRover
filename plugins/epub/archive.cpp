// SPDX-License-Identifier: GPL-3.0-or-later
#include "epub.h"
#include <windows.h>
#include <miniz.h>
#include <algorithm>

namespace epub
{
void input::poll () const
{
	require (!host->jobs->cancelled (job), RP_E_CANCELLED, "Cancelled");
}

void input::read (uint64_t offset, char *dst, size_t count) const
{
	while (count)
	{
		poll ();
		uint32_t got = 0, n = (uint32_t) std::min<size_t> (count, max_read);
		auto status = host->streams->read_at (stream, job, offset, dst, n, &got);
		require (!status, status, "EPUB read failed");
		require (got && got <= n, RP_E_IO, "Short EPUB read");
		offset += got;
		dst += got;
		count -= got;
	}
}

bool valid_path (string_view path)
{
	if (path.empty () || path.size () > 2048 || path.find_first_of ("\\%?#:") != path.npos
		|| !MultiByteToWideChar (CP_UTF8, MB_ERR_INVALID_CHARS, path.data (), (int) path.size (), nullptr, 0))
		return false;
	for (unsigned char c : path)
		if (c < 32 || c == 127)
			return false;
	for (;;)
	{
		auto slash = path.find ('/');
		auto part = path.substr (0, slash);
		if (part.empty () || part.back () == '.' || part.back () == ' ')
			return false;
		if (slash == path.npos)
			return true;
		path.remove_prefix (slash + 1);
	}
}

static uint16_t word (const char *p)
{
	return (unsigned char) p[0] | ((unsigned char) p[1] << 8);
}

static uint32_t dword (const char *p)
{
	return word (p) | ((uint32_t) word (p + 2) << 16);
}

/* Classic single-disk ZIP. Bound the directory before allocating, then
   validate local headers in offset order and reject overlapping members. */
void archive::index (const input &in, uint64_t size)
{
	require (size >= 58, RP_E_UNSUPPORTED);
	require (size <= 256 * mib, RP_E_LIMIT, "EPUB archive too large");
	string tail ((size_t) std::min<uint64_t> (65535 + 22, size), '\0');
	in.read (size - tail.size (), tail.data (), tail.size ());
	size_t pos = tail.size () - 22;
	while (dword (&tail[pos]) != 0x06054b50 || pos + 22 + word (&tail[pos + 20]) != tail.size ())
	{
		require (pos != 0, RP_E_CORRUPT, "Missing ZIP directory");
		--pos;
	}
	auto end = tail.data () + pos;
	unsigned count = word (end + 10);
	uint64_t offset = dword (end + 16);
	size_t length = dword (end + 12);
	require (!dword (end + 4) && word (end + 8) == count && count, RP_E_UNSUPPORTED);
	require (count <= 4095 && length <= 4 * mib, RP_E_LIMIT, "EPUB directory limit");
	require (offset + length == size - tail.size () + pos);
	string directory (length, '\0');
	in.read (offset, directory.data (), length);
	std::map<uint32_t, string> ordered;
	pos = 0;
	uint64_t total = 0;
	for (unsigned i = 0; i < count; ++i)
	{
		in.poll ();
		require (length - pos >= 46);
		auto p = directory.data () + pos;
		require (dword (p) == 0x02014b50 && !word (p + 34));
		size_t len = word (p + 28);
		pos += 46 + len + word (p + 30) + word (p + 32);
		require (pos <= length);
		string path (p + 46, len);
		member m { dword (p + 20), dword (p + 24), dword (p + 16), dword (p + 42), word (p + 8), word (p + 10) };
		require (ordered.emplace (m.local, path).second);
		if (path.ends_with ('/'))
		{
			require (!m.size);
			path.pop_back ();
		}
		require (valid_path (path) && path != contents, RP_E_CORRUPT, "Invalid ZIP path");
		require (!(m.flags & ~0x80eu) && (m.method == 0 || m.method == 8), RP_E_UNSUPPORTED,
			"Encrypted or unsupported ZIP method");
		require (m.method || m.size == m.packed);
		total += m.size;
		require (m.size <= 16 * mib && m.packed <= 17 * mib && total <= 128 * mib
			&& m.size <= 200ull * m.packed, RP_E_LIMIT, "EPUB expansion limit");
		require (path != "META-INF/encryption.xml" && path != "META-INF/rights.xml",
			RP_E_UNSUPPORTED, "Encrypted EPUB is not supported");
		require (files.emplace (path, m).second, RP_E_CORRUPT, "Duplicate ZIP entry");
	}
	require (pos == length && ordered.begin ()->first == 0 && ordered.begin ()->second == "mimetype");
	uint64_t last = 0;
	for (auto &[where, name] : ordered)
	{
		require (where >= last && (uint64_t) where + 30 <= offset);
		char h[30];
		in.read (where, h, sizeof (h));
		bool folder = name.ends_with ('/');
		auto &m = files.at (folder ? name.substr (0, name.size () - 1) : name);
		require (dword (h) == 0x04034b50 && word (h + 6) == m.flags && word (h + 8) == m.method);
		size_t len = word (h + 26);
		uint64_t data = (uint64_t) where + 30 + len + word (h + 28);
		last = data + m.packed;
		require (last <= offset && len == name.size ());
		string local (len, '\0');
		in.read (where + 30, local.data (), len);
		require (local == name);
		if (!(m.flags & 8))
			require (dword (h + 14) == m.crc && dword (h + 18) == m.packed && dword (h + 22) == m.size);
		if (!where)
			require (!m.method && !word (h + 28), RP_E_UNSUPPORTED);
		if (!folder)
			m.data = data;
	}
	require (extract (in, "mimetype", 64) == "application/epub+zip", RP_E_UNSUPPORTED);
}

string archive::extract (const input &in, const string &path, size_t limit)
{
	auto it = files.find (path);
	require (it != files.end () && it->second.data, RP_E_CORRUPT, "Missing EPUB member");
	auto &m = it->second;
	require (m.size <= limit && expanded + m.size <= 256 * mib, RP_E_LIMIT, "EPUB decode budget exhausted");
	expanded += m.size;
	in.poll ();
	/* One extra byte distinguishes an exact fit from overflow. */
	string out (m.size + 1, '\0');
	constexpr size_t block = 65536;
	size_t done = 0;
	mz_ulong crc = 0;
	auto dst = (mz_uint8 *) out.data ();
	if (!m.method)
	{
		while (done < m.size)
		{
			size_t n = std::min (block, m.size - done);
			in.read (m.data + done, out.data () + done, n);
			crc = mz_crc32 (crc, dst + done, n);
			done += n;
		}
	}
	else
	{
		tinfl_decompressor decoder;
		tinfl_init (&decoder);
		mz_uint8 buf[block];
		size_t fetched = 0, available = 0, start = 0;
		for (;;)
		{
			in.poll ();
			if (!available && fetched < m.packed)
			{
				start = 0;
				available = std::min (block, m.packed - fetched);
				in.read (m.data + fetched, (char *) buf, available);
				fetched += available;
			}
			size_t used = available, n = std::min (block, out.size () - done);
			auto status = tinfl_decompress (&decoder, buf + start, &used, dst, dst + done, &n,
				TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF | (fetched < m.packed ? TINFL_FLAG_HAS_MORE_INPUT : 0));
			require (status >= 0 && done + n <= m.size);
			start += used;
			available -= used;
			crc = mz_crc32 (crc, dst + done, n);
			done += n;
			if (status == TINFL_STATUS_DONE)
			{
				require (fetched == m.packed && !available && done == m.size);
				break;
			}
			require (used || n);
		}
	}
	require (crc == m.crc, RP_E_CORRUPT, "EPUB CRC mismatch");
	out.resize (m.size);
	return out;
}
}
