// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <windows.h>
#include <bcrypt.h>
#include <string>
#include <vector>

#pragma comment (lib, "bcrypt.lib")

/* One CNG hash (MD5/SHA1/SHA256/SHA512).  NTSTATUS < 0 = failure.  */
struct cng_hash
{
	BCRYPT_ALG_HANDLE alg = nullptr;
	BCRYPT_HASH_HANDLE hash = nullptr;
	std::vector<UCHAR> object;
	DWORD digest_len = 0;

	cng_hash () = default;
	cng_hash (const cng_hash &) = delete;
	cng_hash &operator= (const cng_hash &) = delete;

	~cng_hash ()
	{
		if (hash)
			BCryptDestroyHash (hash);
		if (alg)
			BCryptCloseAlgorithmProvider (alg, 0);
	}
};

inline bool
cng_open (cng_hash &h, const wchar_t *alg_id)
{
	DWORD object_len = 0;
	DWORD got = 0;

	if (BCryptOpenAlgorithmProvider (&h.alg, alg_id, nullptr, 0) < 0)
		return false;
	if (BCryptGetProperty (h.alg, BCRYPT_OBJECT_LENGTH,
			(PUCHAR) &object_len, sizeof (object_len), &got, 0) < 0)
		return false;
	if (BCryptGetProperty (h.alg, BCRYPT_HASH_LENGTH,
			(PUCHAR) &h.digest_len, sizeof (h.digest_len), &got, 0) < 0)
		return false;
	h.object.resize (object_len);
	if (BCryptCreateHash (h.alg, &h.hash, h.object.data (), object_len, nullptr, 0, 0) < 0)
		return false;
	return true;
}

inline std::string
hex_bytes (const UCHAR *data, DWORD len)
{
	static const char digits[] = "0123456789abcdef";
	std::string out;

	out.reserve ((size_t) len * 2);
	for (DWORD i = 0; i < len; i++)
	{
		out += digits[data[i] >> 4];
		out += digits[data[i] & 0x0f];
	}
	return out;
}
