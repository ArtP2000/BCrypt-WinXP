/*
 * Minimal replacement for Wine's <wine/debug.h>
 *
 * Messages are sent to the debugger with OutputDebugStringA, so they can be
 * read with DebugView or a debugger. Nothing is written to stdout/stderr,
 * because this DLL is loaded into other programs.
 *
 * Debug builds print every class of message. Release builds keep only
 * "err" and "fixme" messages (unsupported features, broken input); define
 * XPRYPT_DEBUG_TRACE to get trace/warn messages in Release as well, or
 * XPRYPT_NO_DEBUG_OUTPUT to remove all messages.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 */

#ifndef XPRYPT_WINE_DEBUG_H
#define XPRYPT_WINE_DEBUG_H

#include <windows.h>

#if !defined(NDEBUG) && !defined(XPRYPT_DEBUG_TRACE)
#define XPRYPT_DEBUG_TRACE
#endif

#define WINE_DEFAULT_DEBUG_CHANNEL(ch) static const char __wine_dbch_default[] = #ch

__attribute__((format(printf, 4, 5)))
void __cdecl xprypt_dbg_printf( const char *cls, const char *channel, const char *func, const char *format, ... );
const char * __cdecl xprypt_dbgstr_wn( const WCHAR *str, int len );
const char * __cdecl xprypt_dbgstr_longlong( ULONGLONG ll );

#define debugstr_w(s)           xprypt_dbgstr_wn( (s), -1 )
#define debugstr_wn(s, n)       xprypt_dbgstr_wn( (s), (n) )
#define wine_dbgstr_w(s)        xprypt_dbgstr_wn( (s), -1 )
#define wine_dbgstr_longlong(l) xprypt_dbgstr_longlong( (l) )

#define __XPRYPT_DBG_LOG(cls, ...) xprypt_dbg_printf( cls, __wine_dbch_default, __func__, __VA_ARGS__ )
#define __XPRYPT_DBG_NONE(...)     do { } while (0)

#if defined(XPRYPT_NO_DEBUG_OUTPUT)
#define ERR(...)    __XPRYPT_DBG_NONE(__VA_ARGS__)
#define FIXME(...)  __XPRYPT_DBG_NONE(__VA_ARGS__)
#else
#define ERR(...)    __XPRYPT_DBG_LOG( "err", __VA_ARGS__ )
#define FIXME(...)  __XPRYPT_DBG_LOG( "fixme", __VA_ARGS__ )
#endif

#if defined(XPRYPT_DEBUG_TRACE) && !defined(XPRYPT_NO_DEBUG_OUTPUT)
#define WARN(...)   __XPRYPT_DBG_LOG( "warn", __VA_ARGS__ )
#define TRACE(...)  __XPRYPT_DBG_LOG( "trace", __VA_ARGS__ )
#else
#define WARN(...)   __XPRYPT_DBG_NONE(__VA_ARGS__)
#define TRACE(...)  __XPRYPT_DBG_NONE(__VA_ARGS__)
#endif

#endif /* XPRYPT_WINE_DEBUG_H */
