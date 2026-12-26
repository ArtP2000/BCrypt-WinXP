/*
 * xstate.h - GetEnabledXStateFeatures for Windows XP
 *
 * SymCrypt (lib/env_windowsUserModeWin8_1.c) calls GetEnabledXStateFeatures,
 * which kernel32.dll only has since Windows 7 SP1. This header is
 * force-included into that file (and included by xstate.c) and redirects the
 * call to the implementation in xstate.c, so no kernel32 import is created.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 */

#ifndef XPRYPT_XSTATE_H
#define XPRYPT_XSTATE_H

#include <windows.h>

#define GetEnabledXStateFeatures xprypt_GetEnabledXStateFeatures
DWORD64 WINAPI GetEnabledXStateFeatures(void);

#endif /* XPRYPT_XSTATE_H */
