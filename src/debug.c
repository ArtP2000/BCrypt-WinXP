/*
 * Debug output helpers for the <wine/debug.h> replacement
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

#include <stdio.h>
#include <string.h>

#include "xprypt_compat.h"
#include "wine/debug.h"

/*
 * debugstr_w() results are written into a small ring of static buffers, so
 * several of them can be used in one message. Thread-local variables are not
 * used on purpose: implicit TLS does not work on Windows XP in DLLs loaded
 * with LoadLibrary.
 */
#define DBGSTR_BUFFERS     32
#define DBGSTR_BUFFER_SIZE 256

static char dbgstr_buffers[DBGSTR_BUFFERS][DBGSTR_BUFFER_SIZE];
static LONG dbgstr_next;

const char * __cdecl xprypt_dbgstr_wn( const WCHAR *str, int len )
{
    char *buf = dbgstr_buffers[(ULONG)InterlockedIncrement( &dbgstr_next ) % DBGSTR_BUFFERS];
    /* leave room for one escaped character, the closing quote, "..." and the terminator */
    char *dst = buf, *end = buf + DBGSTR_BUFFER_SIZE - 12;

    if (!str) return "(null)";
    if (!((ULONG_PTR)str >> 16))
    {
        _snprintf( buf, DBGSTR_BUFFER_SIZE, "#%04x", (unsigned int)(ULONG_PTR)str );
        buf[DBGSTR_BUFFER_SIZE - 1] = 0;
        return buf;
    }
    if (len < 0) len = (int)wcslen( str );

    *dst++ = 'L';
    *dst++ = '"';
    while (len-- > 0 && dst < end)
    {
        WCHAR c = *str++;
        switch (c)
        {
        case '\n': *dst++ = '\\'; *dst++ = 'n'; break;
        case '\r': *dst++ = '\\'; *dst++ = 'r'; break;
        case '\t': *dst++ = '\\'; *dst++ = 't'; break;
        case '"':  *dst++ = '\\'; *dst++ = '"'; break;
        case '\\': *dst++ = '\\'; *dst++ = '\\'; break;
        default:
            if (c >= ' ' && c <= 126) *dst++ = (char)c;
            else
            {
                _snprintf( dst, buf + DBGSTR_BUFFER_SIZE - dst, "\\x%04x", c );
                dst += 6;
            }
        }
    }
    *dst++ = '"';
    if (len >= 0)
    {
        *dst++ = '.';
        *dst++ = '.';
        *dst++ = '.';
    }
    *dst = 0;
    return buf;
}

const char * __cdecl xprypt_dbgstr_longlong( ULONGLONG ll )
{
    char *buf = dbgstr_buffers[(ULONG)InterlockedIncrement( &dbgstr_next ) % DBGSTR_BUFFERS];

    if (ll >> 32) _snprintf( buf, DBGSTR_BUFFER_SIZE, "%lx%08lx", (ULONG)(ll >> 32), (ULONG)ll );
    else _snprintf( buf, DBGSTR_BUFFER_SIZE, "%lx", (ULONG)ll );
    buf[DBGSTR_BUFFER_SIZE - 1] = 0;
    return buf;
}

void __cdecl xprypt_dbg_printf( const char *cls, const char *channel, const char *func, const char *format, ... )
{
    char buf[1024];
    int len;
    va_list args;

    len = _snprintf( buf, sizeof(buf), "%04lx:%s:%s:%s ", GetCurrentThreadId(), cls, channel, func );
    if (len < 0 || len >= (int)sizeof(buf)) len = 0;

    va_start( args, format );
    _vsnprintf( buf + len, sizeof(buf) - len, format, args );
    va_end( args );
    buf[sizeof(buf) - 1] = 0;

    OutputDebugStringA( buf );
}
