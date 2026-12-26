/*
 * BCryptSetAuditingInterface
 *
 * Not implemented by Wine. Exported because some Windows components
 * import it from bcrypt.dll. The function only checks that the caller
 * holds SeTcbPrivilege and does nothing else.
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

#include "xprypt_compat.h"

/* Win32 error code -> NTSTATUS (FACILITY_NTWIN32) */
static NTSTATUS status_from_win32( DWORD error )
{
    return error ? (NTSTATUS)(0xC0070000 | (error & 0xffff)) : STATUS_UNSUCCESSFUL;
}

NTSTATUS WINAPI BCryptSetAuditingInterface(void)
{
    PRIVILEGE_SET privileges;
    HANDLE token;
    BOOL result = FALSE;
    NTSTATUS status = STATUS_SUCCESS;

    if (!OpenProcessToken( GetCurrentProcess(), TOKEN_QUERY, &token ))
        return status_from_win32( GetLastError() );

    memset( &privileges, 0, sizeof(privileges) );
    privileges.PrivilegeCount = 1;
    privileges.Control = PRIVILEGE_SET_ALL_NECESSARY;
    privileges.Privilege[0].Luid.LowPart = 7; /* SE_TCB_PRIVILEGE */
    privileges.Privilege[0].Luid.HighPart = 0;

    if (!PrivilegeCheck( token, &privileges, &result ))
        status = status_from_win32( GetLastError() );

    CloseHandle( token );
    return status;
}
