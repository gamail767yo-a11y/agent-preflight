#include "classify.h"
#include <string.h>

#define AP_TCP_LISTEN 2u

int ap_parse_endpoint(const char *address, const char *p,
                      unsigned *family, uint16_t *port) {
    uint32_t n=0; size_t i=0; unsigned f;
    if (!address || !p || !family || !port) return 0;
    if (!strcmp(address,"127.0.0.1")) f=AP_V4;
    else if (!strcmp(address,"::1")) f=AP_V6;
    else return 0;
    for (; p[i]; ++i) {
        if (i>=5 || p[i]<'0' || p[i]>'9') return 0;
        n=n*10u+(uint32_t)(p[i]-'0');
    }
    if (!i || n==0 || n>65535) return 0;
    *family=f; *port=(uint16_t)n;
    return 1;
}
int ap_table_fits(size_t bytes, size_t offset, size_t stride, size_t count) {
    return stride != 0 && bytes >= offset && count <= (bytes-offset)/stride;
}

void ap_add(ap_snapshot *s, unsigned family, uint16_t port, const ap_row *r) {
    static const uint8_t v4loop[4]={127,0,0,1};
    static const uint8_t zero[16]={0};
    static const uint8_t v6loop[16]={0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    static const uint8_t mapped[12]={0,0,0,0,0,0,0,0,0,0,255,255};
    int exact=0, potential=0;
    if (!s || !r) return;
    if (family!=AP_V4 && family!=AP_V6) { s->invalid=1; return; }
    if (r->family!=AP_V4 && r->family!=AP_V6) { s->invalid=1; return; }
    if (r->port!=port) return;
    if (r->family==AP_V4 && family==AP_V4) {
        exact=!memcmp(r->addr,v4loop,4);
        potential=!memcmp(r->addr,zero,4);
    } else if (r->family==AP_V6 && family==AP_V6) {
        exact=!memcmp(r->addr,v6loop,16);
        potential=!memcmp(r->addr,zero,16);
    } else if (r->family==AP_V6 && family==AP_V4) {
        /* We do not know v6-only status from this table. */
        potential=!memcmp(r->addr,zero,16) ||
            (!memcmp(r->addr,mapped,12) &&
             (!memcmp(r->addr+12,v4loop,4) || !memcmp(r->addr+12,zero,4)));
    }
    if (!exact && !potential) return;
    /* The API was asked for listeners. A non-LISTEN pertinent row is not
       reliable evidence of absence or presence. */
    if (r->state!=AP_TCP_LISTEN || r->scope!=0) { s->invalid=1; return; }
    if (potential) s->wildcard=1;
    if (exact) {
        if (s->exact==0) s->binder=r->pid;
        else s->binder=0; /* list order cannot affect an ambiguous result */
        if (s->exact<2) ++s->exact;
    }
}

enum ap_reason ap_classify(const ap_snapshot *a, const ap_snapshot *b) {
    if (!a || !b || !a->complete4 || !a->complete6 ||
        !b->complete4 || !b->complete6 || a->invalid || b->invalid)
        return AP_SCOPE_UNKNOWN;
    if (a->wildcard!=b->wildcard || a->exact!=b->exact ||
        a->binder!=b->binder) return AP_CHANGED;
    if (a->wildcard || a->exact>1) return AP_AMBIGUOUS;
    if (!a->exact) return AP_NO_VISIBLE;
    if (!a->binder) return AP_BINDER_UNAVAILABLE;
    return AP_BIND_CONTEXT_OBSERVED;
}

const char *ap_reason_string(enum ap_reason r) {
    switch(r) {
      case AP_INVALID_INPUT: return "invalid_input";
      case AP_CHANGED: return "binding_observation_changed";
      case AP_NO_VISIBLE: return "no_visible_listener";
      case AP_AMBIGUOUS: return "binding_ambiguous";
      case AP_BINDER_UNAVAILABLE: return "binding_pid_unavailable";
      case AP_BIND_CONTEXT_OBSERVED: return "binding_context_observed";
      default: return "listener_scope_unknown";
    }
}
/* Not a worktree diagnostic, so never report match/different. */
int ap_exit_code(enum ap_reason r) {
    (void)r;
    return 2;
}
