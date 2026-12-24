/* Windows SDK-only opt-in listener observation. NOT a worktree verifier. */
#if !defined(_WIN32)
#error This collector needs the Windows SDK; compile test-classify.c on other OSes.
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h> /* IPv6 MIB types require Ws2ipdef via this public header. */
#include <windows.h>
#include <iphlpapi.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "classify.h"

#define AP_MAX_TABLE_BYTES (16u*1024u*1024u)
#define AP_QUERY_RETRIES 3

/* Runtime loading uses only the real System32 directory, not the working
   directory or PATH. Never load helpers from a project. */
typedef DWORD (WINAPI *extended_table_fn)(PVOID, PDWORD, BOOL, ULONG, TCP_TABLE_CLASS, ULONG);

static int get_table(extended_table_fn fn, ULONG family, void **buffer, DWORD *bytes) {
    *buffer=NULL; *bytes=0;
    for (int tries=0; tries<AP_QUERY_RETRIES; ++tries) {
        DWORD need=0, rc=fn(NULL,&need,FALSE,family,TCP_TABLE_OWNER_PID_LISTENER,0);
        if (rc!=ERROR_INSUFFICIENT_BUFFER || need<sizeof(DWORD) ||
            need>AP_MAX_TABLE_BYTES) return 0;
        void *buf=calloc(1,(size_t)need);
        if (!buf) return 0;
        DWORD got=need;
        rc=fn(buf,&got,FALSE,family,TCP_TABLE_OWNER_PID_LISTENER,0);
        if (rc==NO_ERROR && got>=sizeof(DWORD) && got<=need) {
            *buffer=buf; *bytes=got;
            return 1;
        }
        free(buf);
        if (rc!=ERROR_INSUFFICIENT_BUFFER) return 0;
    }
    return 0;
}
static uint16_t read_network_port(DWORD raw) {
    const uint8_t *bytes=(const uint8_t *)&raw;
    return (uint16_t)(((uint16_t)bytes[0]<<8)|bytes[1]);
}
static uint32_t read_network_scope(DWORD raw) {
    const uint8_t *bytes=(const uint8_t *)&raw;
    return ((uint32_t)bytes[0]<<24)|((uint32_t)bytes[1]<<16)|
           ((uint32_t)bytes[2]<<8)|bytes[3];
}
static void collect_table(extended_table_fn fn, ULONG af,
                          unsigned family, uint16_t port, ap_snapshot *s) {
    void *buf=NULL;
    DWORD bytes=0, count=0;
    if (!get_table(fn,af,&buf,&bytes)) return;
    memcpy(&count,buf,sizeof(count));
    if (af==AF_INET) {
        size_t offset=offsetof(MIB_TCPTABLE_OWNER_PID,table);
        size_t stride=sizeof(MIB_TCPROW_OWNER_PID);
        if (ap_table_fits((size_t)bytes,offset,stride,(size_t)count)) {
            for (DWORD i=0; i<count; ++i) {
                MIB_TCPROW_OWNER_PID row; ap_row r={0};
                /* Use the actual SDK's alignment and layout. */
                memcpy(&row,(const uint8_t *)buf+offset+(size_t)i*stride,stride);
                r.family=AP_V4;
                memcpy(r.addr,&row.dwLocalAddr,4);
                r.port=read_network_port(row.dwLocalPort);
                r.state=row.dwState; r.pid=row.dwOwningPid;
                ap_add(s,family,port,&r);
            }
            s->complete4=1;
        }
    } else if (af==AF_INET6) {
        size_t offset=offsetof(MIB_TCP6TABLE_OWNER_PID,table);
        size_t stride=sizeof(MIB_TCP6ROW_OWNER_PID);
        if (ap_table_fits((size_t)bytes,offset,stride,(size_t)count)) {
            for (DWORD i=0; i<count; ++i) {
                MIB_TCP6ROW_OWNER_PID row; ap_row r={0};
                memcpy(&row,(const uint8_t *)buf+offset+(size_t)i*stride,stride);
                r.family=AP_V6;
                memcpy(r.addr,row.ucLocalAddr,16);
                r.port=read_network_port(row.dwLocalPort);
                r.scope=read_network_scope(row.dwLocalScopeId);
                r.state=row.dwState; r.pid=row.dwOwningPid;
                ap_add(s,family,port,&r);
            }
            s->complete6=1;
        }
    }
    free(buf);
}
static ap_snapshot observe(extended_table_fn fn, unsigned family, uint16_t p) {
    ap_snapshot s={0};
    collect_table(fn,AF_INET,family,p,&s);
    collect_table(fn,AF_INET6,family,p,&s);
    return s;
}
int main(int argc, char **argv) {
    unsigned family=0; uint16_t port=0;
    if (argc!=3 || !ap_parse_endpoint(argv[1],argv[2],&family,&port)) {
        fputs("Expected one literal loopback address (127.0.0.1 or ::1) and one port (1-65535).\n",stderr);
        return 2;
    }
    enum ap_reason why=AP_SCOPE_UNKNOWN;
    HMODULE dll=LoadLibraryExW(L"iphlpapi.dll",NULL,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (dll) {
        FARPROC raw=GetProcAddress(dll,"GetExtendedTcpTable");
        if (raw && sizeof(raw)==sizeof(extended_table_fn)) {
            extended_table_fn fn=NULL;
            memcpy(&fn,&raw,sizeof(fn)); /* avoid incompatible function-pointer casts */
            ap_snapshot a=observe(fn,family,port);
            ap_snapshot b=observe(fn,family,port);
            why=ap_classify(&a,&b);
        }
        FreeLibrary(dll);
    }
    /* All emitted values are from an allowlist or a validated port. */
    const char *address=family==AP_V4?"127.0.0.1":"[::1]";
    if (printf("{\"diagnostic_schema_version\":1,\"evidence_kind\":\"windows_tcp_table_observation\",\"worktree_status\":\"unknown\",\"reason\":\"%s\",\"endpoint\":\"%s:%u\"}\n",
               ap_reason_string(why),address,(unsigned)port)<0) return 2;
    return ap_exit_code(why);
}
