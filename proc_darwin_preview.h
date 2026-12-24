#ifndef AP_DARWIN_PREVIEW_H
#define AP_DARWIN_PREVIEW_H
#include <sys/param.h>
#include <stdint.h>
enum { AP_OK, AP_SCOPE_UNKNOWN, AP_NO_LISTENER, AP_AMBIGUOUS,
       AP_OWNER_UNKNOWN, AP_CWD_UNKNOWN, AP_CHANGED };
struct ap_observation {
    int32_t pid;
    uint32_t uid;
    uint64_t socket_id, generation, n_scope_generation, start, cwd_device, cwd_inode;
    char cwd[MAXPATHLEN];
};
int ap_probe(uint16_t port, int ipv6, struct ap_observation *out);
#endif
