// SPDX-License-Identifier: GPL-3.0-or-later
#include "cert.h"
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>

namespace cert
{
void native_certificate (report &r, view der)
{
	auto start = reinterpret_cast<const unsigned char *> (der.data ());
	auto p = start;
	auto x = d2i_X509 (nullptr, &p, long (der.size ()));
	bool complete = x && p == start + der.size ();
	X509_free (x);
	require (complete);
	for (bool sha1 : { false, true })
	{
		unsigned char digest[EVP_MAX_MD_SIZE];
		unsigned n = 0;
		require (EVP_Digest (start, der.size (), digest, &n,
			sha1 ? EVP_sha1 () : EVP_sha256 (), nullptr) == 1, RP_E_INTERNAL);
		r.bytes (sha1 ? "SHA-1" : "SHA-256", { reinterpret_cast<char *> (digest), n });
	}
}

void native_signed (view der)
{
	// Authenticode often uses PKCS#7 content ANY rather than CMS OCTET STRING.
	auto start = reinterpret_cast<const unsigned char *> (der.data ());
	auto p = start;
	auto pkcs = d2i_PKCS7 (nullptr, &p, long (der.size ()));
	if (pkcs)
	{
		bool ok = PKCS7_type_is_signed (pkcs) && p == start + der.size ();
		PKCS7_free (pkcs);
		require (ok);
		return;
	}
	ERR_clear_error ();
	p = start;
	auto cms = d2i_CMS_ContentInfo (nullptr, &p, long (der.size ()));
	bool ok = cms && OBJ_obj2nid (CMS_get0_type (cms)) == NID_pkcs7_signed && p == start + der.size ();
	CMS_ContentInfo_free (cms);
	require (ok);
}
}
