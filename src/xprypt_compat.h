/*
 * xprypt_compat.h - lets the Wine sources (src/bcrypt_main.c, ncrypt/main.c)
 * build against the mingw-w64 headers instead of Wine's own headers.
 *
 * This header is force-included before the Wine sources (gcc -include), so
 * they stay unmodified. It includes the system headers in an order that works,
 * which turns their #include lines into no-ops, and then adds what the system
 * headers lack.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 */

#ifndef XPRYPT_COMPAT_H
#define XPRYPT_COMPAT_H

/*
 * Request the newest bcrypt.h declarations (pseudo handles, HKDF, ECC curve
 * names, ...). This only affects which declarations are visible: the DLL only
 * imports functions that exist on Windows XP.
 */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NTDDI_VERSION
#define NTDDI_VERSION 0x0A000008 /* NTDDI_WIN10_VB */
#endif

/* SAL annotation used by symcrypt.h (Wine's sal.h defines it as empty) */
#ifndef _Analysis_noreturn_
#define _Analysis_noreturn_
#endif

#include <assert.h>
#include <stdarg.h>
#include <stdlib.h>

#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <winternl.h>
#include <ntsecapi.h>
#include <wincrypt.h>
#include <bcrypt.h>

/* Wine's winnt.h extension */
#ifndef ARRAY_SIZE
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#endif

/* Missing from the mingw-w64 headers */
#ifndef STATUS_AUTH_TAG_MISMATCH
#define STATUS_AUTH_TAG_MISMATCH ((NTSTATUS)0xC000A002)
#endif
#ifndef BCRYPT_CHACHA20_POLY1305_ALGORITHM
#define BCRYPT_CHACHA20_POLY1305_ALGORITHM L"CHACHA20_POLY1305"
#endif
#ifndef BCRYPT_ECDH_ALGORITHM
#define BCRYPT_ECDH_ALGORITHM L"ECDH"
#endif
#ifndef BCRYPT_ECDSA_ALGORITHM
#define BCRYPT_ECDSA_ALGORITHM L"ECDSA"
#endif
#ifndef BCRYPT_TLS1_1_KDF_ALGORITHM
#define BCRYPT_TLS1_1_KDF_ALGORITHM L"TLS1_1_KDF"
#endif
#ifndef BCRYPT_TLS1_2_KDF_ALGORITHM
#define BCRYPT_TLS1_2_KDF_ALGORITHM L"TLS1_2_KDF"
#endif
#ifndef BCRYPT_HKDF_ALGORITHM
#define BCRYPT_HKDF_ALGORITHM L"HKDF"
#endif
#ifndef BCRYPT_ECC_CURVE_NAME
#define BCRYPT_ECC_CURVE_NAME L"ECCCurveName"
#endif
#ifndef BCRYPT_ECC_CURVE_25519
#define BCRYPT_ECC_CURVE_25519 L"curve25519"
#endif
#ifndef BCRYPT_ECC_CURVE_SECP256R1
#define BCRYPT_ECC_CURVE_SECP256R1 L"secP256r1"
#endif
#ifndef BCRYPT_ECC_CURVE_SECP384R1
#define BCRYPT_ECC_CURVE_SECP384R1 L"secP384r1"
#endif
#ifndef BCRYPT_ECC_CURVE_SECP521R1
#define BCRYPT_ECC_CURVE_SECP521R1 L"secP521r1"
#endif
#ifndef BCRYPT_ECC_CURVE_BRAINPOOLP256R1
#define BCRYPT_ECC_CURVE_BRAINPOOLP256R1 L"brainpoolP256r1"
#endif
#ifndef BCRYPT_ECC_CURVE_BRAINPOOLP384R1
#define BCRYPT_ECC_CURVE_BRAINPOOLP384R1 L"brainpoolP384r1"
#endif

/* Implemented in auditing.c; not declared by the system headers */
NTSTATUS WINAPI BCryptSetAuditingInterface(void);

#endif /* XPRYPT_COMPAT_H */
