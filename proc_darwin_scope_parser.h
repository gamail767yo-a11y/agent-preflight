#ifndef AP_DARWIN_SCOPE_PARSER_H
#define AP_DARWIN_SCOPE_PARSER_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * Veto-only decoder for the private little-endian, pack(4) TCP pcblist_n
 * profile described by Apple XNU 11215 and current published source, with record
 * sizes independently measured on Darwin 25.4 ARM64. It does NOT establish
 * complete provider registration, ownership or routing. The supplemental
 * observation is never sufficient to produce a match.
 *
 * Source (field layout facts, not a stable API):
 * https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.1.10/bsd/netinet/in_pcb.h
 * https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.1.10/bsd/sys/socketvar.h
 * https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.1.10/bsd/netinet/tcp_var.h
 * https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/in_pcblist.c
 *
 * Do not define PRIVATE against installed SDK headers or recreate kernel
 * pointers. Read bounded bytes, accept only the known record profile, and
 * reject unknown layouts rather than treating them as unrelated.
 */
enum { AP_N_VETO = 0, AP_N_CONSISTENT = 1, AP_N_UNSTABLE = 2 };
enum { AP_N_HEADER = 24, AP_N_INPCB = 104, AP_N_SOCKET = 104,
       AP_N_RCVBUF = 32, AP_N_SNDBUF = 32, AP_N_STATS = 136, AP_N_TCP = 204,
       AP_N_MAX_ROWS = 24000, AP_N_MAX_TABLE = 16 * 1024 * 1024 };
enum { AP_N_AF_INET = 2, AP_N_AF_INET6 = 30, AP_N_TCP_PROTO = 6,
       AP_N_STREAM = 1, AP_N_LISTEN = 1, AP_N_MAX_STATE = 10 };
enum { AP_N_IPV4 = 1, AP_N_IPV6 = 2, AP_N_MAPPED = 4 };

struct ap_n_expected {
    uint64_t id, pcb_generation;
    uint32_t uid, family, flags;
    unsigned char address[16];
};

/* Normalized *entire observed BSD prefix* used only to explain a deficit
 * in the supplemental view. No global endpoint/owner authority follows.
 * No raw pointer is dereferenced or exported. Socketless rows are allowed
 * only with a nonzero unique PCB generation and matching normalized fields;
 * an applicable socketless listener still vetoes in the usual parser. */
struct ap_n_bsd_row {
    uint64_t id, pcb_generation;
    uint32_t uid, family, flags, type, protocol, state;
    uint16_t port, peer;
    unsigned char address[16], foreign[16];
};
struct ap_n_bsd_key {
    uint64_t pcb_generation, id;
};
struct ap_n_bsd_inventory {
    struct ap_n_bsd_row *items;
    struct ap_n_bsd_key *keys;
    uint64_t *ids;
    size_t capacity, rows;
    uint32_t count;
    uint64_t pcb_epoch, socket_epoch;
    int valid;
};

static int ap_n_key_cmp(const void *a,const void *b) {
    uint64_t x=((const struct ap_n_bsd_key *)a)->pcb_generation;
    uint64_t y=((const struct ap_n_bsd_key *)b)->pcb_generation;
    return x<y ? -1 : x>y;
}
static int ap_n_u64_cmp(const void *a,const void *b) {
    uint64_t x=*(const uint64_t *)a,y=*(const uint64_t *)b;
    return x<y ? -1 : x>y;
}
/* Only a stable independently parsed BSD table may be finalized. Nonzero,
 * unique PCB generations prevent equal-looking or duplicate prefix records
 * from standing in for a missing PCB. */
static inline int ap_n_bsd_finish(struct ap_n_bsd_inventory *view) {
    if (!view || view->count>AP_N_MAX_ROWS || view->rows>view->count ||
        view->rows>view->capacity || view->rows>AP_N_MAX_ROWS ||
        (view->rows && (!view->items || !view->keys || !view->ids))) return 0;
    for (size_t i=0;i<view->rows;i++) {
        const struct ap_n_bsd_row *row=&view->items[i];
        if (!row->pcb_generation || row->pcb_generation>view->pcb_epoch) return 0;
        view->keys[i]=(struct ap_n_bsd_key){row->pcb_generation,row->id};
        view->ids[i]=row->id;
    }
    if (view->rows>1) {
        qsort(view->keys,view->rows,sizeof(*view->keys),ap_n_key_cmp);
        qsort(view->ids,view->rows,sizeof(*view->ids),ap_n_u64_cmp);
    }
    for (size_t i=1;i<view->rows;i++) {
        if (view->keys[i-1].pcb_generation==view->keys[i].pcb_generation) return 0;
        if (view->ids[i] && view->ids[i-1]==view->ids[i]) return 0;
    }
    return 1;
}
static int ap_n_bsd_prefix_match(const struct ap_n_bsd_row *a,
                                 const struct ap_n_bsd_row *b) {
    return a->id==b->id && a->pcb_generation==b->pcb_generation &&
        a->uid==b->uid && a->family==b->family && a->flags==b->flags &&
        a->type==b->type && a->protocol==b->protocol && a->state==b->state &&
        a->port==b->port && a->peer==b->peer &&
        memcmp(a->address,b->address,16)==0 && memcmp(a->foreign,b->foreign,16)==0;
}
static int ap_n_duplicate_bsd_key(const struct ap_n_bsd_inventory *view,
                                  uint64_t gen,uint64_t id) {
    struct ap_n_bsd_key key={gen,id};
    if (!view->rows) return 0;
    const struct ap_n_bsd_key *found=bsearch(&key,view->keys,view->rows,
                                            sizeof(*view->keys),ap_n_key_cmp);
    // A nonzero duplicate generation or socket identity may be a duplicate
    // BSD group rather than an independent provider. Veto conservatively.
    return found || (id && bsearch(&id,view->ids,view->rows,sizeof(*view->ids),ap_n_u64_cmp));
}

static uint16_t ap_n_le16(const unsigned char *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint16_t ap_n_be16(const unsigned char *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}
static uint32_t ap_n_le32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
        ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t ap_n_le64(const unsigned char *p) {
    return (uint64_t)ap_n_le32(p) | ((uint64_t)ap_n_le32(p+4) << 32);
}
static int ap_n_zero(const unsigned char *p, size_t n) {
    for (size_t i=0; i<n; i++) if (p[i]) return 0;
    return 1;
}

/* This is only a profile selector, not a compatibility guarantee. The
 * caller must separately validate the exact record layout. */
static int ap_n_profile_version(const char *version,size_t n) {
    if (!version || n<7 || n>64 || version[n-1]!=0 ||
        version[0]!='2' || (version[1]!='4' && version[1]!='5') ||
        version[2]!='.') return 0;
    unsigned components=0,digits=0;
    for (size_t i=3;i<n-1;i++) {
        if (version[i]>='0' && version[i]<='9') {
            if (++digits>6) return 0;
        } else if (version[i]=='.' && digits && components==0) {
            components++; digits=0;
        } else return 0;
    }
    return components==1 && digits>0;
}

/* Same deliberately narrow address semantics as the BSD collector. Values
 * here are Darwin AF numbers, never Linux host constants. */
static int ap_n_endpoint(uint32_t family, unsigned flags, const unsigned char *a, int ipv6) {
    int unspecified=ap_n_zero(a,16);
    int loopback6=ap_n_zero(a,15) && a[15]==1;
    int mapped=ap_n_zero(a,10) && a[10]==0xff && a[11]==0xff;
    int loopback4=a[12]==127 && a[13]==0 && a[14]==0 && a[15]==1;
    int wildcard4=ap_n_zero(a+12,4);
    if (family==AP_N_AF_INET) {
        if (flags!=AP_N_IPV4 || !ap_n_zero(a,12)) return -1;
        return ipv6 ? 0 : (loopback4 || wildcard4);
    }
    if (family!=AP_N_AF_INET6 || !(flags&(AP_N_IPV4|AP_N_IPV6)) ||
        (flags&~(unsigned)(AP_N_IPV4|AP_N_IPV6|AP_N_MAPPED))) return -1;
    if ((flags&AP_N_MAPPED) && !mapped) return -1;
    if (!(flags&AP_N_IPV6) && !mapped) return -1;
    if (ipv6) {
        if (!(flags&AP_N_IPV6) || mapped) return 0;
        return loopback6 || unspecified;
    }
    if (unspecified || (mapped && (loopback4 || wildcard4)) ||
        ((flags&AP_N_IPV4) && (loopback4 || wildcard4))) return -1;
    return 0;
}

#ifdef AP_TEST_SCOPE_DIAGNOSTIC
#include <stdio.h>
#define AP_N_RETURN(result, code) do { \
    fprintf(stderr,"AP_SCOPE_DIAG n_%s %u %zu %zu %d\n",code,count,rows,found,(int)(result)); \
    return (result); \
} while (0)
#else
#define AP_N_RETURN(result, code) do { return (result); } while (0)
#endif

static struct ap_n_bsd_row ap_n_decode_bsd_row(const unsigned char *ip,
                                              const unsigned char *so,
                                              const unsigned char *tcp) {
    struct ap_n_bsd_row row={
        .id=ap_n_le64(so+8), .pcb_generation=ap_n_le64(ip+28),
        .uid=ap_n_le32(so+64), .family=ap_n_le32(so+40), .flags=ip[44],
        .type=ap_n_le16(so+16), .protocol=ap_n_le32(so+36),
        .state=ap_n_le32(tcp+36), .port=ap_n_be16(ip+18),
        .peer=ap_n_be16(ip+16)
    };
    memcpy(row.address,ip+64,16);
    memcpy(row.foreign,ip+48,16);
    return row;
}

/* Returns AP_N_CONSISTENT only when the supplemental observation is
 * structurally complete according to the known profile and does not
 * contradict the already-selected BSD candidate. This is not a positive
 * authority and does not imply no alternative provider exists. */
static int ap_n_parse_with_bsd(const unsigned char *data, size_t len, uint16_t port,
                      int ipv6, const struct ap_n_expected *expected,
                      const struct ap_n_bsd_inventory *bsd,
                      uint64_t *observed_socket_generation) {
    static const uint32_t kinds[]={16,1,2,4,8,32};
    static const uint32_t sizes[]={AP_N_INPCB,AP_N_SOCKET,AP_N_RCVBUF,
                                   AP_N_SNDBUF,AP_N_STATS,AP_N_TCP};
    const unsigned char *rec[6];
    size_t off=AP_N_HEADER, rows=0, found=0;
    uint64_t socket_gen=0;
    uint32_t count=0;
    int prefix_ok=bsd && bsd->valid && bsd->count<=AP_N_MAX_ROWS &&
        bsd->rows<=bsd->count && bsd->rows<=bsd->capacity &&
        (!bsd->rows || (bsd->items && bsd->keys && bsd->ids));
    if (!observed_socket_generation) AP_N_RETURN(AP_N_VETO, "no_output");
    *observed_socket_generation=0;
    if (!data || !port || (ipv6!=0 && ipv6!=1) ||
        len<AP_N_HEADER || len>AP_N_MAX_TABLE ||
        ap_n_le32(data)!=AP_N_HEADER) AP_N_RETURN(AP_N_VETO, "header_layout");
    if (expected && (!expected->id || !expected->pcb_generation ||
        ap_n_endpoint(expected->family,expected->flags,expected->address,ipv6)!=1))
        AP_N_RETURN(AP_N_VETO, "invalid_expected");
    count=ap_n_le32(data+4);
    if (count>AP_N_MAX_ROWS) AP_N_RETURN(AP_N_VETO, "count_limit");
    if (count==0) AP_N_RETURN(len==AP_N_HEADER && !expected ? AP_N_CONSISTENT : AP_N_VETO, "empty_header");
    if (len<2*AP_N_HEADER || ap_n_le32(data+len-AP_N_HEADER)!=AP_N_HEADER)
        AP_N_RETURN(AP_N_VETO, "footer_layout");
    const unsigned char *last=data+len-AP_N_HEADER;
    // An impossible footer count or zero-count/nonempty header is a
    // malformed view, not retryable snapshot movement.
    if (ap_n_le32(last+4)>AP_N_MAX_ROWS) AP_N_RETURN(AP_N_VETO, "footer_count_limit");
    if (ap_n_le32(last+4)!=count ||
        ap_n_le64(last+8)!=ap_n_le64(data+8) ||
        ap_n_le64(last+16)!=ap_n_le64(data+16)) AP_N_RETURN(AP_N_UNSTABLE, "epoch_unstable");
    size_t end=len-AP_N_HEADER;

    /* Require exact complete groups in the published BSD order; any other
     * provider layout, count underflow/overflow, malformed kind or missing
     * padding is unclassifiable, not safely irrelevant. */
    while (off<end) {
        if (++rows>count || rows>AP_N_MAX_ROWS) AP_N_RETURN(AP_N_VETO, "row_overcount");
        for (size_t j=0;j<6;j++) {
            const size_t aligned=((size_t)sizes[j]+7u)&~(size_t)7u;
            if (end-off<aligned ||
                ap_n_le32(data+off)!=sizes[j] ||
                ap_n_le32(data+off+4)!=kinds[j]) AP_N_RETURN(AP_N_VETO, "group_layout");
            rec[j]=data+off;
            off+=aligned;
        }
        const unsigned char *ip=rec[0], *so=rec[1], *tcp=rec[5];
        // The XNU emitter writes BSD groups first, then the snapshotted
        // registered userland provider groups. Compare every BSD row in
        // its emitted order, not just the selected socket or row count.
        if (prefix_ok) {
            struct ap_n_bsd_row normalized=ap_n_decode_bsd_row(ip,so,tcp);
            if (rows<=bsd->rows) {
                if (!ap_n_bsd_prefix_match(&bsd->items[rows-1],&normalized))
                    prefix_ok=0;
            } else if (ap_n_duplicate_bsd_key(bsd,normalized.pcb_generation,normalized.id)) {
                // An extra group cannot replace an omitted provider group
                // by simply duplicating a previously observed BSD record.
                prefix_ok=0;
            }
        }
        uint64_t id=ap_n_le64(so+8);
        int sameid=expected && id==expected->id;
        uint16_t local=ap_n_be16(ip+18);
        if (local!=port) {
            if (sameid) AP_N_RETURN(AP_N_VETO, "selected_wrong_port");
            continue;
        }
        uint32_t family=ap_n_le32(so+40), flags=ip[44];
        int hit=ap_n_endpoint(family,flags,ip+64,ipv6);
        if (hit<0 || (sameid && hit!=1)) AP_N_RETURN(AP_N_VETO, "endpoint_unclear");
        if (!hit) continue;
        uint16_t peer=ap_n_be16(ip+16);
        uint32_t state=ap_n_le32(tcp+36);
        /* Veto all relevant filter or divert flags, including unknown bits,
         * before classifying a non-listening row. Do not infer from PID. */
        uint64_t pcb_gen=ap_n_le64(ip+28), row_socket_gen=ap_n_le64(so+76);
        if (!id || !pcb_gen || !row_socket_gen ||
            pcb_gen>ap_n_le64(data+8) || row_socket_gen>ap_n_le64(data+16) ||
            ap_n_le16(so+16)!=AP_N_STREAM ||
            ap_n_le32(so+36)!=AP_N_TCP_PROTO ||
            ap_n_le32(so+100)!=0 ||
            state>AP_N_MAX_STATE) AP_N_RETURN(AP_N_VETO, "relevant_metadata");
        if (state!=AP_N_LISTEN) {
            /* A known nonlistener with an actual peer cannot itself be a
             * listener. A missing peer or contradictory same socket ID
             * remains unclear (important for incomplete userland records). */
            if (state<2 || !peer || ap_n_zero(ip+48,16) || sameid) AP_N_RETURN(AP_N_VETO, "relevant_nonlistener");
            continue;
        }
        if (peer || !ap_n_zero(ip+48,16) || !expected || !sameid || ++found!=1)
            AP_N_RETURN(AP_N_VETO, "unmatched_listener");
        socket_gen=row_socket_gen;
        if (pcb_gen!=expected->pcb_generation ||
            ap_n_le32(so+64)!=expected->uid ||
            family!=expected->family || flags!=expected->flags ||
            memcmp(ip+64,expected->address,16)!=0) AP_N_RETURN(AP_N_VETO, "selected_mismatch");
    }
    /* A complete supplemental table follows the original strict path.
     * A deficit may be explained ONLY by an independent, stable same-epoch
     * BSD table whose fully observed prefix matches exactly, with every
     * supplemental extra group accounted for by the header difference.
     * XNU counts dead/stopping PCBs, while its emitters omit them; the
     * count difference alone is never sufficient. No hidden/unregistered
     * provider completeness or atomic routing is asserted. */
    if (off!=end) AP_N_RETURN(AP_N_VETO, "tail_incomplete");
    if (found!=(expected ? 1u : 0u)) AP_N_RETURN(AP_N_VETO, "selected_missing");
    if (rows!=count) {
        if (!bsd || !bsd->valid || bsd->count>AP_N_MAX_ROWS ||
            bsd->rows>bsd->count || bsd->rows>bsd->capacity ||
            (bsd->rows && (!bsd->items || !bsd->keys || !bsd->ids)))
            AP_N_RETURN(AP_N_VETO, "reconcile_inventory_invalid");
        if (!prefix_ok) AP_N_RETURN(AP_N_VETO, "reconcile_prefix_mismatch");
        if (bsd->count>count || bsd->rows>rows ||
            (size_t)(count-bsd->count)!=rows-bsd->rows)
            AP_N_RETURN(AP_N_VETO, "reconcile_count_mismatch");
        // All structural, pertinent-row, identity, prefix and count checks
        // passed. A mismatch in only the cross-view epoch is acquisition
        // incoherence, not proof of conflict or consistency; initial callers
        // may reacquire both views, final callers still return changed.
        if (bsd->pcb_epoch!=ap_n_le64(data+8) ||
            bsd->socket_epoch!=ap_n_le64(data+16))
            AP_N_RETURN(AP_N_UNSTABLE, "reconcile_epoch_mismatch");
        *observed_socket_generation=socket_gen;
        AP_N_RETURN(AP_N_CONSISTENT, "reconciled_bsd_deficit");
    }
    *observed_socket_generation=socket_gen;
    AP_N_RETURN(AP_N_CONSISTENT, "consistent");
}
#undef AP_N_RETURN

// Standalone parser fixtures without a BSD inventory retain strict behavior.
static inline int ap_n_parse(const unsigned char *data, size_t len, uint16_t port,
                             int ipv6, const struct ap_n_expected *expected,
                             uint64_t *observed_socket_generation) {
    return ap_n_parse_with_bsd(data,len,port,ipv6,expected,NULL,observed_socket_generation);
}

#endif
