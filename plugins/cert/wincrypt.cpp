// SPDX-License-Identifier: GPL-3.0-or-later
#include "cert.h"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>

namespace cert
{
void native_certificate (report &r, view der)
{
	auto p = reinterpret_cast<const BYTE *> (der.data ());
	auto context = CertCreateCertificateContext (X509_ASN_ENCODING, p, DWORD (der.size ()));
	require (context != nullptr);
	CertFreeCertificateContext (context);
	for (bool sha1 : { false, true })
	{
		BYTE result[32];
		ULONG n = sha1 ? 20 : 32;
		BCRYPT_ALG_HANDLE algorithm_handle = nullptr;
		require (BCryptOpenAlgorithmProvider (&algorithm_handle, sha1 ? BCRYPT_SHA1_ALGORITHM :
			BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0, RP_E_INTERNAL);
		auto status = BCryptHash (algorithm_handle, nullptr, 0, const_cast<BYTE *> (p),
			ULONG (der.size ()), result, n);
		BCryptCloseAlgorithmProvider (algorithm_handle, 0);
		require (status >= 0, RP_E_INTERNAL);
		r.bytes (sha1 ? "SHA-1" : "SHA-256", { reinterpret_cast<char *> (result), n });
	}
}

void native_signed (view der)
{
	// The outer ContentInfo is present. Ask Crypt32 to decode its type.
	auto h = CryptMsgOpenToDecode (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, nullptr, nullptr);
	require (h != nullptr, RP_E_INTERNAL);
	DWORD type = 0, n = sizeof (type);
	bool ok = CryptMsgUpdate (h, reinterpret_cast<const BYTE *> (der.data ()), DWORD (der.size ()), TRUE)
		&& CryptMsgGetParam (h, CMSG_TYPE_PARAM, 0, &type, &n) && type == CMSG_SIGNED;
	CryptMsgClose (h);
	require (ok);
}
}
