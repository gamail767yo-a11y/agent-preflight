//go:build darwin && cgo && preflight_darwin_preview

#include "proc_darwin_preview.h"
#include "proc_darwin_scope_parser.h"
#include "proc_darwin_initial_pair.h"
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <netinet/in_pcb.h>
#include <netinet/tcp.h>
#include <netinet/tcp_var.h>
#include <netinet/tcp_fsm.h>
#include <arpa/inet.h>
#include <libproc.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

// The primary BSD collector uses SDK declarations. The supplemental _n
// veto decoder uses one explicitly bounded private byte profile and cannot
// establish ownership. Opaque IDs are never dereferenced or exposed.
#define AP_MAX_TABLE (16u * 1024u * 1024u)
#define AP_MAX_PROCS 16384
#define AP_MAX_FDS 120000
#define AP_MAX_ROWS 24000
#define AP_SCAN_MS 1500

struct selected_socket {
    uint64_t id, generation;
    uid_t uid;
    int family, flags;
    struct in6_addr address;
};

// Returns 0 (unrelated), 1 (candidate), or -1 (possible/unsupported scope).
static int endpoint(int family, unsigned flags, const struct in6_addr *addr, int ipv6) {
    // Native IPv4 occupies the final four bytes of Apple's in4in6_addr.
    uint32_t v4;
    memcpy(&v4, &addr->s6_addr[12], sizeof(v4));
    int v4candidate = v4 == htonl(INADDR_LOOPBACK) || v4 == htonl(INADDR_ANY);
    if (family == AF_INET) {
        if (flags != INP_IPV4) return -1;
        return ipv6 ? 0 : v4candidate;
    }
    if (family != AF_INET6 || !(flags & (INP_IPV4 | INP_IPV6)) ||
        (flags & ~(INP_IPV4 | INP_IPV6 | INP_V4MAPPEDV6))) return -1;
    if (ipv6) {
        if (!(flags & INP_IPV6)) return 0;
        if (IN6_IS_ADDR_V4MAPPED(addr)) return 0;
        return IN6_IS_ADDR_LOOPBACK(addr) || IN6_IS_ADDR_UNSPECIFIED(addr);
    }
    // Deliberately conservative, matching Linux's wildcard/mapped rule.
    if (IN6_IS_ADDR_UNSPECIFIED(addr) ||
        (IN6_IS_ADDR_V4MAPPED(addr) && v4candidate) ||
        ((flags & INP_IPV4) && v4candidate)) return -1;
    return 0;
}

static int same_socket(const struct selected_socket *a, const struct selected_socket *b) {
    return a->id == b->id && a->generation == b->generation && a->uid == b->uid &&
        a->family == b->family && a->flags == b->flags &&
        memcmp(&a->address, &b->address, sizeof(a->address)) == 0;
}

// Internal retry status is only a transport/snapshot inconsistency before any
// candidate evidence is returned. Never retry a final ambiguous/unknown owner.
#define AP_TABLE_UNSTABLE (-7)
#ifdef AP_TEST_SCOPE_DIAGNOSTIC
// Test-build-only scalar diagnostics. Never output epochs, IDs, ports,
// addresses, paths, raw records, or process metadata.
static uint64_t ap_diag_bsd_gen, ap_diag_bsd_sogen;
static int ap_diag_bsd_stable;
#define AP_BSD_MARK(first, nrows, code) do { \
    ap_diag_bsd_gen=(first).xig_gen; \
    ap_diag_bsd_sogen=(first).xig_sogen; \
    ap_diag_bsd_stable=1; \
    fprintf(stderr,"AP_SCOPE_DIAG bsd_snapshot %u %zu 0 %d\n",(first).xig_count,(nrows),(int)(code)); \
} while (0)
#define AP_BSD_RESET() do { ap_diag_bsd_stable=0; } while (0)
#define AP_SCOPE_MARK(code,a,b,c,d) do { fprintf(stderr,"AP_SCOPE_DIAG %s %u %u %u %d\n",code,(unsigned)(a),(unsigned)(b),(unsigned)(c),(int)(d)); } while (0)
#else
#define AP_BSD_MARK(first,nrows,code) do { } while (0)
#define AP_BSD_RESET() do { } while (0)
#define AP_SCOPE_MARK(code,a,b,c,d) do { } while (0)
#endif

static int capture_bsd_row(struct ap_n_bsd_inventory *view, size_t index,
                           const struct xtcpcb64 *record) {
    if (!view || !view->items || index>=view->capacity || index>=AP_N_MAX_ROWS)
        return 0;
    const struct xinpcb64 *pcb=&record->xt_inpcb;
    const struct xsocket64 *so=&pcb->xi_socket;
    if ((pcb->xi_len!=0 && pcb->xi_len!=sizeof(*pcb)) ||
        !pcb->inp_gencnt || (uint32_t)record->t_state>AP_N_MAX_STATE)
        return 0;
    // Socketless BSD records are not owner evidence; they may participate
    // only through a nonzero unique PCB generation and exact all-field match.
    if (so->xso_so) {
        if (so->xso_len!=sizeof(*so)) return 0;
    } else if (so->xso_len || so->so_type || so->xso_protocol ||
               so->xso_family || so->so_uid) return 0;
    struct ap_n_bsd_row row={
        .id=so->xso_so,.pcb_generation=pcb->inp_gencnt,
        .uid=so->so_uid,.family=(uint32_t)so->xso_family,
        .flags=pcb->inp_vflag,.type=(uint32_t)so->so_type,
        .protocol=(uint32_t)so->xso_protocol,.state=(uint32_t)record->t_state,
        .port=ntohs(pcb->inp_lport),.peer=ntohs(pcb->inp_fport)
    };
    memcpy(row.address,&pcb->in6p_laddr,16);
    memcpy(row.foreign,&pcb->in6p_faddr,16);
    view->items[index]=row;
    return 1;
}

static int parse_table_inventory(const unsigned char *data, size_t len, uint16_t port, int ipv6,
                                 struct selected_socket *out, struct ap_n_bsd_inventory *view) {
    int status = AP_SCOPE_UNKNOWN, ambiguous = 0, possible = 0, owner_unknown = 0;
    struct xinpgen first, last;
    size_t off, rows = 0, found = 0;
    int inventory_ok=view && view->items && view->keys && view->ids;
    if (view) { view->valid=0; view->rows=0; }
    AP_BSD_RESET();
    if (!data || !out || len < sizeof(first) || len > AP_MAX_TABLE) goto end;
    memcpy(&first, data, sizeof(first));
    if (first.xig_len != sizeof(first) || first.xig_count > AP_MAX_ROWS) goto end;
    // XNU returns only the header when there are zero PCBs.
    if (first.xig_count == 0 && len == sizeof(first)) {
        status=AP_NO_LISTENER;
        if (inventory_ok) {
            view->count=0; view->pcb_epoch=first.xig_gen; view->socket_epoch=first.xig_sogen;
            view->valid=ap_n_bsd_finish(view);
        }
        AP_BSD_MARK(first,rows,status);
        goto end;
    }
    off = sizeof(first);
    for (; off < len;) {
        uint32_t record_len;
        if (len - off < sizeof(record_len)) goto end;
        memcpy(&record_len, data + off, sizeof(record_len));
        if (record_len > len - off) goto end;
        if (record_len == sizeof(last)) {
            memcpy(&last, data + off, sizeof(last));
            if (off + sizeof(last) != len || rows > first.xig_count || last.xig_count > AP_MAX_ROWS) goto end;
            if (first.xig_gen != last.xig_gen || first.xig_sogen != last.xig_sogen ||
                first.xig_count != last.xig_count) {
                status = AP_TABLE_UNSTABLE;
                goto end;
            }
            // XNU's get_tcp_inp_list excludes dead/stopping PCBs; the count
            // includes these, so it is an upper bound rather than row count.
            if (possible) status = AP_SCOPE_UNKNOWN;
            else if (ambiguous) status = AP_AMBIGUOUS;
            else if (owner_unknown) status = AP_OWNER_UNKNOWN;
            else if (found == 0) status = AP_NO_LISTENER;
            else status = AP_OK;
            if (inventory_ok) {
                view->count=first.xig_count;
                view->rows=rows;
                view->pcb_epoch=first.xig_gen;
                view->socket_epoch=first.xig_sogen;
                view->valid=ap_n_bsd_finish(view);
            }
            AP_BSD_MARK(first,rows,status);
            goto end;
        }
        if (record_len != sizeof(struct xtcpcb64) || ++rows > AP_MAX_ROWS) goto end;
        struct xtcpcb64 row;
        memcpy(&row, data + off, sizeof(row));
        off += sizeof(row);
        if (inventory_ok && !capture_bsd_row(view,rows-1,&row))
            inventory_ok=0;
        if (row.t_state != TCPS_LISTEN || ntohs(row.xt_inpcb.inp_lport) != port) continue;
        const struct xinpcb64 *pcb = &row.xt_inpcb;
        const struct xsocket64 *so = &pcb->xi_socket;
        // Darwin 25 leaves the inner xi_len zero; the outer SDK record
        // size remains mandatory. Reject any nonzero inconsistent inner size.
        if ((pcb->xi_len != 0 && pcb->xi_len != sizeof(*pcb)) || so->xso_len != sizeof(*so) || so->xso_protocol != IPPROTO_TCP || so->so_type != SOCK_STREAM ||
            pcb->inp_gencnt == 0 || pcb->inp_gencnt > first.xig_gen) { possible = 1; continue; }
        struct selected_socket candidate = {
            .id=so->xso_so, .generation=pcb->inp_gencnt, .uid=so->so_uid,
            .family=so->xso_family, .flags=pcb->inp_vflag, .address=pcb->in6p_laddr
        };
        int hit = endpoint(candidate.family, (unsigned)candidate.flags, &candidate.address, ipv6);
        if (hit < 0) { possible = 1; continue; }
        if (!hit) continue;
        if (candidate.id == 0 || candidate.uid != geteuid()) { owner_unknown = 1; continue; }
        if (found) ambiguous = 1;
        *out = candidate;
        found++;
    }
end:
    AP_SCOPE_MARK("bsd_result",0,0,0,status);
    return status;
}

// Existing standalone BSD parser fixtures intentionally supply no inventory.
static inline int parse_table(const unsigned char *data,size_t len,uint16_t port,
                              int ipv6,struct selected_socket *out) {
    return parse_table_inventory(data,len,port,ipv6,out,NULL);
}

static int table_once(uint16_t port, int ipv6, struct selected_socket *out,
                      struct ap_n_bsd_inventory *view) {
    if (view) { view->valid=0;view->rows=0; }
    size_t len = 0;
    if (sysctlbyname("net.inet.tcp.pcblist64", NULL, &len, NULL, 0) ||
        len < sizeof(struct xinpgen) || len > AP_MAX_TABLE) {
        AP_SCOPE_MARK("bsd_size",0,0,0,AP_SCOPE_UNKNOWN);
        return AP_SCOPE_UNKNOWN;
    }
    size_t cap = len;
    unsigned char *data = malloc(cap);
    if (!data) {
        AP_SCOPE_MARK("bsd_alloc",0,0,0,AP_SCOPE_UNKNOWN);
        return AP_SCOPE_UNKNOWN;
    }
    int status = AP_SCOPE_UNKNOWN;
    if (sysctlbyname("net.inet.tcp.pcblist64", data, &len, NULL, 0)) {
        if (errno == ENOMEM) status = AP_TABLE_UNSTABLE;
        AP_SCOPE_MARK("bsd_fetch",0,0,0,status);
    } else if (len <= cap) {
        status = parse_table_inventory(data, len, port, ipv6, out, view);
    }
    free(data);
    return status;
}

/* The same known private byte profile is described in XNU sources for
 * Darwin 24 (macOS 15) and 25 (macOS 26). Runtime native verification is
 * still required on each target. Unrecognized major versions and malformed
 * release strings do not silently select a layout. */
static int n_profile(void) {
#if !defined(__x86_64__) && !defined(__arm64__) && !defined(__aarch64__)
    return 0;
#else
    char version[64];
    memset(version,0,sizeof(version));
    size_t n=sizeof(version);
    if (sysctlbyname("kern.osrelease",version,&n,NULL,0) || n>sizeof(version))
        return 0;
    return ap_n_profile_version(version,n);
#endif
}

static int n_scope_once(uint16_t port, int ipv6, const struct selected_socket *selected,
                        const struct ap_n_bsd_inventory *view, uint64_t *scope_generation) {
    if (!scope_generation) return AP_N_VETO;
    *scope_generation=0;
    if (!n_profile()) { AP_SCOPE_MARK("n_profile",0,0,0,AP_N_VETO); return AP_N_VETO; }
    size_t len=0;
    if (sysctlbyname("net.inet.tcp.pcblist_n",NULL,&len,NULL,0) ||
        len<AP_N_HEADER || len>AP_N_MAX_TABLE) { AP_SCOPE_MARK("n_size",0,0,0,AP_N_VETO); return AP_N_VETO; }
    const size_t cap=len;
    unsigned char *data=malloc(cap);
    if (!data) return AP_N_VETO;
    int status=AP_N_VETO;
    struct ap_n_expected expected;
    if (selected) {
        expected.id=selected->id;
        expected.pcb_generation=selected->generation;
        expected.uid=selected->uid;
        expected.family=(uint32_t)selected->family;
        expected.flags=(uint32_t)selected->flags;
        memcpy(expected.address,&selected->address,sizeof(expected.address));
    }
    if (sysctlbyname("net.inet.tcp.pcblist_n",data,&len,NULL,0)) {
        if (errno==ENOMEM) status=AP_N_UNSTABLE;
    } else if (len<=cap) {
#ifdef AP_TEST_SCOPE_DIAGNOSTIC
        if (len>=AP_N_HEADER && ap_n_le32(data)==AP_N_HEADER)
            AP_SCOPE_MARK("n_epochs_equal",ap_diag_bsd_stable,
                ap_diag_bsd_gen==ap_n_le64(data+8),ap_diag_bsd_sogen==ap_n_le64(data+16),0);
#endif
        status=ap_n_parse_with_bsd(data,len,port,ipv6,selected ? &expected : NULL,view,scope_generation);
    }
    AP_SCOPE_MARK("n_result",0,0,0,status);
    free(data);
    return status;
}

struct initial_context {
    uint16_t port;
    int ipv6;
    struct selected_socket *selected;
    struct ap_n_bsd_inventory *view;
};

/* These adapters translate only the explicitly typed native acquisition
 * instability statuses to retry. No unknown is reclassified as instability. */
static int initial_primary(void *context,struct ap_pair_identity *identity) {
    struct initial_context *c=context;
    memset(c->selected,0,sizeof(*c->selected));
    c->view->valid=0;c->view->rows=0;
    int result=table_once(c->port,c->ipv6,c->selected,c->view);
    switch (result) {
    case AP_OK:
        identity->id=c->selected->id;
        identity->pcb_generation=c->selected->generation;
        identity->uid=c->selected->uid;
        identity->family=(uint32_t)c->selected->family;
        identity->flags=(uint32_t)c->selected->flags;
        memcpy(identity->address,&c->selected->address,16);
        return AP_PAIR_SELECTED;
    case AP_NO_LISTENER: return AP_PAIR_ABSENT;
    case AP_TABLE_UNSTABLE: return AP_PAIR_ACQUISITION_UNSTABLE;
    case AP_AMBIGUOUS: return AP_PAIR_AMBIGUOUS;
    case AP_OWNER_UNKNOWN: return AP_PAIR_OWNER_UNKNOWN;
    case AP_CHANGED: return AP_PAIR_CHANGED;
    default: return AP_PAIR_SCOPE_UNKNOWN;
    }
}

static int initial_supplementary(void *context,const struct ap_pair_identity *identity,
                                 uint64_t *scope_generation) {
    struct initial_context *c=context;
    int status=n_scope_once(c->port,c->ipv6,identity ? c->selected : NULL,c->view,scope_generation);
    switch (status) {
    case AP_N_CONSISTENT: return AP_PAIR_SUPP_CONSISTENT;
    case AP_N_UNSTABLE: return AP_PAIR_SUPP_ACQUISITION_UNSTABLE;
    default: return AP_PAIR_SUPP_VETO;
    }
}

static int initial_observation(uint16_t port,int ipv6,struct selected_socket *selected,
                               struct ap_n_bsd_inventory *view,uint64_t *scope_generation) {
    struct initial_context context={port,ipv6,selected,view};
    switch (ap_pair_initial(&context,initial_primary,initial_supplementary,scope_generation)) {
    case AP_PAIR_SELECTED: return AP_OK;
    case AP_PAIR_ABSENT: return AP_NO_LISTENER;
    case AP_PAIR_AMBIGUOUS: return AP_AMBIGUOUS;
    case AP_PAIR_OWNER_UNKNOWN: return AP_OWNER_UNKNOWN;
    case AP_PAIR_CHANGED: return AP_CHANGED;
    default: return AP_SCOPE_UNKNOWN;
    }
}

static int64_t now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int get_bsd(int pid, struct proc_bsdinfo *b) {
    errno = 0;
    int n = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, b, sizeof(*b));
    if (n != sizeof(*b)) return (n == 0 && errno == ESRCH) ? 0 : -1;
    if (b->pbi_pid != (uint32_t)pid || b->pbi_uid != geteuid() || b->pbi_start_tvsec == 0 ||
        b->pbi_start_tvusec >= 1000000 || b->pbi_start_tvsec > (UINT64_MAX - b->pbi_start_tvusec)/1000000) return -1;
    if (b->pbi_status == SZOMB) return 0;
    return 1;
}

static uint64_t process_start(const struct proc_bsdinfo *b) {
    return b->pbi_start_tvsec * 1000000 + b->pbi_start_tvusec;
}

static int fd_match(int pid, int fd, const struct selected_socket *selected, uint16_t port, int ipv6) {
    struct socket_fdinfo info;
    errno = 0;
    int n = proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info));
    if (n != sizeof(info)) return -1;
    const struct socket_info *so = &info.psi;
    if (so->soi_so != selected->id) return 0;
    if (info.pfi.fi_type != PROX_FDTYPE_SOCKET || so->soi_kind != SOCKINFO_TCP || so->soi_protocol != IPPROTO_TCP || so->soi_type != SOCK_STREAM ||
        so->soi_family != selected->family || (so->soi_state & SOI_S_NOFDREF)) return -1;
    const struct tcp_sockinfo *tcp = &so->soi_proto.pri_tcp;
    const struct in_sockinfo *in = &tcp->tcpsi_ini;
    if (in->insi_lport != (int)htons(port) || tcp->tcpsi_state != TSI_S_LISTEN ||
        in->insi_gencnt != selected->generation || in->insi_vflag != selected->flags ||
        memcmp(&in->insi_laddr.ina_6, &selected->address, sizeof(selected->address)) != 0 ||
        endpoint(so->soi_family, in->insi_vflag, &in->insi_laddr.ina_6, ipv6) != 1) return -1;
    // XNU fill_fileinfo sets PROC_FP_SHARED for a fileglob with >1 reference.
    // We cannot prove sharing is confined to this process (other UID, inherited
    // descriptors, SCM_RIGHTS/fileport). Reject *all* shared descriptors.
    return (info.pfi.fi_status & PROC_FP_SHARED) ? 2 : 1;
}

static int observe_cwd(int pid, struct ap_observation *out) {
    struct proc_vnodepathinfo v;
    if (proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &v, sizeof(v)) != sizeof(v)) return 0;
    const char *path = v.pvi_cdir.vip_path;
    size_t n = strnlen(path, sizeof(v.pvi_cdir.vip_path));
    if (n == 0 || n >= sizeof(v.pvi_cdir.vip_path)-1 || n >= sizeof(out->cwd) || path[0] != '/' ||
        memchr(path, '\r', n) || memchr(path, '\n', n)) return 0;
    const struct vinfo_stat *vs = &v.pvi_cdir.vip_vi.vi_stat;
    struct stat st;
    if (!S_ISDIR(vs->vst_mode) || vs->vst_ino == 0 || stat(path, &st) || !S_ISDIR(st.st_mode) ||
        (uint64_t)st.st_ino != vs->vst_ino || (uint32_t)st.st_dev != vs->vst_dev) return 0;
    out->cwd_device = vs->vst_dev;
    out->cwd_inode = vs->vst_ino;
    memcpy(out->cwd, path, n + 1);
    return 1;
}

int ap_probe(uint16_t port, int ipv6, struct ap_observation *out) {
    memset(out, 0, sizeof(*out));
    struct selected_socket selected, last_socket;
    struct ap_n_bsd_inventory view={0};
    view.capacity=AP_N_MAX_ROWS;
    view.items=malloc(view.capacity*sizeof(*view.items));
    view.keys=malloc(view.capacity*sizeof(*view.keys));
    view.ids=malloc(view.capacity*sizeof(*view.ids));
    if (!view.items || !view.keys || !view.ids) {
        free(view.items);free(view.keys);free(view.ids);
        return AP_SCOPE_UNKNOWN;
    }
    int *pids=NULL;
    uint64_t scope_generation=0,last_scope_generation=0;
    int result=initial_observation(port,ipv6,&selected,&view,&scope_generation);
    if (result!=AP_OK) goto end;
    pids = calloc(AP_MAX_PROCS, sizeof(int));
    if (!pids) { result=AP_OWNER_UNKNOWN; goto end; }
    int count = proc_listpids(PROC_UID_ONLY, geteuid(), pids, AP_MAX_PROCS * sizeof(int));
    int pid = 0, fd = -1, remaining = AP_MAX_FDS, seen_self = 0;
    uint64_t start = 0;
    result = AP_OWNER_UNKNOWN;
    if (count <= 0 || count >= AP_MAX_PROCS * (int)sizeof(int) || count % sizeof(int)) goto end;
    int64_t begin = now_ms();
    if (begin < 0) goto end;
    for (int i = 0; i < count/(int)sizeof(int); i++) {
        int64_t now = now_ms();
        if (now < begin || now-begin > AP_SCAN_MS || remaining <= 0 || pids[i] <= 0) goto end;
        if (pids[i] == getpid()) seen_self = 1;
        struct proc_bsdinfo b;
        int valid = get_bsd(pids[i], &b);
        if (valid == 0) continue;
        if (valid < 0) goto end;
        errno = 0;
        int size = proc_pidinfo(pids[i], PROC_PIDLISTFDS, 0, NULL, 0);
        if (size == 0 && errno == ESRCH) continue;
        if (size <= 0 || size > AP_MAX_FDS * (int)sizeof(struct proc_fdinfo) || size % sizeof(struct proc_fdinfo)) goto end;
        struct proc_fdinfo *fds = malloc((size_t)size);
        if (!fds) goto end;
        errno = 0;
        int n = proc_pidinfo(pids[i], PROC_PIDLISTFDS, 0, fds, size);
        if (n == 0 && errno == ESRCH) { free(fds); continue; }
        if (n < 0 || (n == 0 && errno != 0) || n >= size || n % sizeof(*fds) || n/(int)sizeof(*fds) > remaining) { free(fds); goto end; }
        remaining -= n/(int)sizeof(*fds);
        for (int j = 0; j < n/(int)sizeof(*fds); j++) {
            if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            now = now_ms();
            if (now < begin || now-begin > AP_SCAN_MS) { free(fds); goto end; }
            int hit = fd_match(pids[i], fds[j].proc_fd, &selected, port, ipv6);
            if (hit < 0) { free(fds); goto end; }
            if (hit == 2 || (hit == 1 && pid)) { free(fds); result=AP_AMBIGUOUS; goto end; }
            if (hit == 1) { pid=pids[i]; fd=fds[j].proc_fd; start=process_start(&b); }
        }
        free(fds);
    }
    if (!seen_self || !pid || fd < 0 || !start) goto end;
    struct proc_bsdinfo b1, b2;
    result = AP_CHANGED;
    if (get_bsd(pid, &b1) != 1 || process_start(&b1) != start || fd_match(pid, fd, &selected, port, ipv6) != 1) goto end;
    if (!observe_cwd(pid, out)) { result = AP_CWD_UNKNOWN; goto end; }
    if (table_once(port, ipv6, &last_socket, &view) != AP_OK || !same_socket(&selected, &last_socket) ||
        n_scope_once(port,ipv6,&last_socket,&view,&last_scope_generation)!=AP_N_CONSISTENT ||
        !scope_generation || scope_generation!=last_scope_generation ||
        fd_match(pid, fd, &selected, port, ipv6) != 1 || get_bsd(pid, &b2) != 1 || process_start(&b2) != start) goto end;
    out->pid = pid;
    out->uid = selected.uid;
    out->socket_id = selected.id;
    out->generation = selected.generation;
    out->n_scope_generation = scope_generation;
    out->start = start;
    result = AP_OK;
end:
    free(pids);
    free(view.items);
    free(view.keys);
    free(view.ids);
    return result;
}
