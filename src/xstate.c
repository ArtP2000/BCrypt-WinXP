/*
 * GetEnabledXStateFeatures replacement (see xstate.h)
 *
 * Windows XP does not save the AVX register state, so only the x87 and SSE
 * state are reported. SymCrypt then disables its AVX2 and AVX-512 code paths
 * (AES-NI, PCLMULQDQ and SHA extensions stay in use).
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

#include "xstate.h"

DWORD64 WINAPI GetEnabledXStateFeatures(void)
{
    static DWORD64 s_uXState = 0;
    DWORD64 _uXState;

    if (s_uXState)
    {
        return s_uXState;
    }

    _uXState = XSTATE_MASK_LEGACY_FLOATING_POINT;
    if (IsProcessorFeaturePresent(PF_XMMI_INSTRUCTIONS_AVAILABLE))
    {
        _uXState |= XSTATE_MASK_LEGACY_SSE;
    }

    s_uXState = _uXState;
    return _uXState;
}
