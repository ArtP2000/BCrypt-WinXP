# xprypt

Wine's implementations of `bcrypt.dll` and `ncrypt.dll` (Cryptography API: Next Generation),
built with MinGW-w64 for Windows XP:

| DLL | Wine source | Contents |
|---|---|---|
| `xprypt.dll` | `dlls/bcrypt` | Cryptographic primitives (BCrypt API), using [SymCrypt](https://github.com/microsoft/SymCrypt) from Wine's `libs/symcrypt` |
| `xpcrypn.dll` | `dlls/ncrypt` | Key storage API (NCrypt); imports `xprypt.dll` |

The Wine sources and SymCrypt are used without modifications, and they are built the way Wine builds
them: GCC compiles the C sources and assembles SymCrypt's GNU as files. The project adds only the build
files, compatibility headers for the mingw-w64 headers, `BCryptSetAuditingInterface` and a replacement
for `GetEnabledXStateFeatures`, which Windows XP lacks.

Both DLLs target Windows XP SP3 (x86) and Windows XP x64 / Server 2003: they only import functions of
`msvcrt.dll`, `kernel32.dll` and `advapi32.dll` that exist there (and `xprypt.dll`, for `xpcrypn.dll`).

## Supported functionality

`xprypt.dll` exports the `bcrypt.dll` API (see [src/xprypt.def](src/xprypt.def)):

| Kind | Algorithms |
|---|---|
| Hashes, HMAC | MD2, MD4, MD5, SHA-1, SHA-256, SHA-384, SHA-512 |
| Symmetric ciphers | AES (ECB, CBC, CFB, GCM), AES-GMAC, DES and 3DES (ECB, CBC) |
| Asymmetric | RSA (PKCS#1, OAEP, PSS), DSA, DH, ECDH and ECDSA (P-256, P-384, P-521, generic curves) |
| Key derivation | PBKDF2, TLS 1.1 / 1.2 PRF, HKDF, `BCryptDeriveKey` (`HASH`, `TRUNCATE`), `BCryptDeriveKeyCapi` |
| Other | RNG, algorithm pseudo handles (`BCRYPT_*_ALG_HANDLE`) |

RC4, ChaCha20-Poly1305 and AES-CCM can be opened, but encryption with them is not implemented yet.
Provider registration and context functions (`BCryptRegisterProvider`, `BCryptAddContextFunction`, ...)
are stubs.

`xpcrypn.dll` exports what Wine's [ncrypt/ncrypt.spec](ncrypt/ncrypt.spec) lists:

- NCrypt functions for RSA and ECDSA (P-256, P-384, P-521) keys: creating, importing and exporting keys,
  signing, verifying, encrypting and decrypting. Keys only exist in memory; persisted keys
  (`NCryptOpenKey`, named keys in `NCryptCreatePersistedKey`) are not supported.
- The BCrypt functions that `ncrypt.dll` exports on Windows, forwarded to `xprypt.dll`.
- Stubs for the remaining functions. They are exported so that programs importing them load, and raise
  an exception when called, like Wine's stubs.

All of this matches Wine.

## Building

Requirements:

- CMake 3.21 or later and Ninja.
- MinGW-w64 toolchains with the `msvcrt` runtime: a 32-bit one for x86 and a 64-bit one for x64
  (tested with GCC 16 and the win32 thread model).

Point the presets in [CMakePresets.json](CMakePresets.json) at the toolchains and build:

```bat
set MINGW32_ROOT=C:\path\to\mingw32
set MINGW64_ROOT=C:\path\to\mingw64

cmake --preset mingw-x86
cmake --build --preset mingw-x86
cmake --preset mingw-x64
cmake --build --preset mingw-x64
```

The DLLs are written to `out\mingw-x86\` and `out\mingw-x64\`. `xpcrypn.dll` needs `xprypt.dll`
next to it (or anywhere in the DLL search path).
The `mingw-x86-debug` and `mingw-x64-debug` presets build without optimization (SymCrypt itself
is always optimized, see [symcrypt/CMakeLists.txt](symcrypt/CMakeLists.txt)).

Without presets, run CMake from a shell that has the toolchain's `bin` folder in `PATH`
(the 32-bit compiler does not work without it):

```bat
cmake -S . -B out\x64 -G Ninja -DCMAKE_C_COMPILER=C:/path/to/mingw64/bin/gcc.exe
cmake --build out\x64
```

### Options

| Option | Default | Meaning |
|---|---|---|
| `XPRYPT_SYMCRYPT_ASM` | `ON` | SymCrypt's x86/x64 optimizations: AES-NI, PCLMULQDQ, SHA extensions and the assembler code. `OFF` builds portable C code. |
| `XPRYPT_BUILD_TESTS` | `ON` | Build the tests (see Testing). |

CPU features are detected at run time, so the same DLL also works on processors without them.
AVX2 and AVX-512 code is never used, because Windows XP does not save the AVX register state
(see [src/xstate.c](src/xstate.c)).

## Repository layout

| Path | Contents |
|---|---|
| `src/bcrypt_main.c` | Wine's `dlls/bcrypt/bcrypt_main.c`, unmodified |
| `src/xprypt_compat.h` | Force-included into the Wine sources: system headers and the definitions they lack |
| `src/wine/debug.h`, `src/debug.c` | Replacement for Wine's debug channels (used by both DLLs) |
| `src/auditing.c` | `BCryptSetAuditingInterface` (not implemented by Wine) |
| `src/xstate.c`, `src/xstate.h` | `GetEnabledXStateFeatures` for Windows XP, used by SymCrypt |
| `src/xprypt.def`, `src/xprypt.rc` | Exports and version resource of `xprypt.dll` |
| `ncrypt/` | Wine's `dlls/ncrypt` (`main.c`, `ncrypt.spec`, `Makefile.in`), unmodified, plus `CMakeLists.txt` and the version resource |
| `symcrypt/` | Wine's `libs/symcrypt`, unmodified, plus `CMakeLists.txt` |
| `symcrypt/mingw/` | Definitions that Wine's headers provide and mingw-w64 lacks |
| `cmake/WineSpec.cmake` | Generates the exports (`.def`) and stubs of a DLL from a Wine `.spec` file |
| `tests/` | Comparison tests against the DLLs of the system |

## Debug output

Messages from Wine's `TRACE`/`WARN`/`FIXME`/`ERR` macros are sent to `OutputDebugString`
(view them with DebugView or a debugger). Debug builds print all of them, Release builds only
`FIXME` and `ERR`. Define `XPRYPT_DEBUG_TRACE` to get all messages in Release, or
`XPRYPT_NO_DEBUG_OUTPUT` to remove them. Calls to stubs are reported as well.

## Testing

The tests compare the DLLs with the ones of the system, which must be Windows 8.1 or later:

- [tests/bcrypt_compare.c](tests/bcrypt_compare.c) runs the same operations through `xprypt.dll` and
  `bcrypt.dll` and checks that the results match or interoperate: hashes, HMAC, AES/DES/3DES, AES-GCM,
  PBKDF2, TLS 1.2 PRF (if the system has it), and RSA, ECDH and ECDSA keys generated by one DLL and
  used by the other. HKDF is checked against RFC 5869.
- [tests/ncrypt_compare.c](tests/ncrypt_compare.c) generates RSA and ECDSA keys with `xpcrypn.dll` and
  `ncrypt.dll`, passes the public keys to the other DLL and checks signatures and RSA encryption in
  both directions. It also checks the forwarding of BCrypt functions to `xprypt.dll`.

```bat
ctest --preset mingw-x86
ctest --preset mingw-x64
```

## Updating from Wine

1. Copy `dlls/bcrypt/bcrypt_main.c` to `src/bcrypt_main.c`, and `main.c`, `ncrypt.spec` and
   `Makefile.in` of `dlls/ncrypt` to `ncrypt/`. If they use definitions that the mingw-w64 headers
   lack, add them to `src/xprypt_compat.h`. New exports of `bcrypt_main.c` go into `src/xprypt.def`;
   the exports of `xpcrypn.dll` follow `ncrypt.spec` automatically.
2. Replace `symcrypt/inc`, `symcrypt/lib`, `symcrypt/scripts` and the other files of `libs/symcrypt`.
   Keep `symcrypt/CMakeLists.txt` and `symcrypt/mingw`. The source list is read from
   `symcrypt/Makefile.in`, so new files are picked up automatically.
3. Build x86 and x64 and run the tests.

## Known differences from Windows

- `BCryptEncrypt`/`BCryptDecrypt` with AES-GCM and a non-NULL input of length 0 return
  without computing the tag (Wine behaviour). Pass `NULL` as input to authenticate data without payload.

## License

xprypt is distributed under the GNU Lesser General Public License, version 2.1 or later,
see [COPYING.LIB](COPYING.LIB). The Wine code is copyright of the Wine authors.

SymCrypt is copyright Microsoft Corporation and licensed under the MIT license,
see [symcrypt/LICENSE.txt](symcrypt/LICENSE.txt).
