/* Test-owned harmless loader canary. Never distributed with the observer.
 * Exported name is in observer-dll-canary.def. The function does no I/O or
 * OS calls; it returns one ordinary API failure code if accidentally selected.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

DWORD WINAPI ap_canary(PVOID table, PDWORD bytes, BOOL ordered,
                      ULONG family, TCP_TABLE_CLASS cls, ULONG reserved) {
    (void)table; (void)bytes; (void)ordered;
    (void)family; (void)cls; (void)reserved;
    return ERROR_NOT_SUPPORTED;
}
