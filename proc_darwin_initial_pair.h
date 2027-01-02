#ifndef AP_DARWIN_INITIAL_PAIR_H
#define AP_DARWIN_INITIAL_PAIR_H

#include <stdint.h>
#include <string.h>

/*
 * Initial dual-snapshot acquisition policy only. A selected candidate
 * means eligible for the existing FD/CWD and final checks, NOT a match.
 * This portable policy is also tested with synthetic callbacks.
 */
enum {
    AP_PAIR_SELECTED, AP_PAIR_ABSENT, AP_PAIR_ACQUISITION_UNSTABLE,
    AP_PAIR_SCOPE_UNKNOWN, AP_PAIR_AMBIGUOUS, AP_PAIR_OWNER_UNKNOWN,
    AP_PAIR_CHANGED
};
enum {
    AP_PAIR_SUPP_CONSISTENT, AP_PAIR_SUPP_ACQUISITION_UNSTABLE, AP_PAIR_SUPP_VETO
};
enum { AP_PAIR_MAX_ATTEMPTS = 3 };

struct ap_pair_identity {
    uint64_t id, pcb_generation;
    uint32_t uid, family, flags;
    unsigned char address[16];
};
typedef int (*ap_pair_primary_fn)(void *,struct ap_pair_identity *);
typedef int (*ap_pair_supp_fn)(void *,const struct ap_pair_identity *,uint64_t *);

static int ap_pair_same_identity(const struct ap_pair_identity *a,const struct ap_pair_identity *b) {
    return a->id==b->id && a->pcb_generation==b->pcb_generation &&
        a->uid==b->uid && a->family==b->family && a->flags==b->flags &&
        memcmp(a->address,b->address,16)==0;
}

/*
 * A retry restarts BOTH views. It is permitted only when the previous
 * acquisition had a specifically typed unstable snapshot; arbitrary unknown
 * and all real vetoes are terminal. If a stable primary observation was
 * already made, keep its full identity (or absence) as an anchor: a later
 * different primary observation is a detected change, never a new success.
 * No retries are available to the final recheck via this interface.
 */
static int ap_pair_initial(void *context,ap_pair_primary_fn primary,
                           ap_pair_supp_fn supplementary,uint64_t *scope_generation) {
    if (!scope_generation) return AP_PAIR_SCOPE_UNKNOWN;
    *scope_generation=0;
    if (!primary || !supplementary) return AP_PAIR_SCOPE_UNKNOWN;

    int anchored=0, anchor_status=AP_PAIR_SCOPE_UNKNOWN;
    struct ap_pair_identity anchor={0};
    for (unsigned attempt=0;attempt<AP_PAIR_MAX_ATTEMPTS;attempt++) {
        struct ap_pair_identity current={0};
        int first=primary(context,&current);
        if (first==AP_PAIR_ACQUISITION_UNSTABLE) continue;
        if (first!=AP_PAIR_SELECTED && first!=AP_PAIR_ABSENT) {
            /* Explicit terminal primary results are not retried. Unrecognized
             * callback status must not leak a success. */
            switch (first) {
            case AP_PAIR_AMBIGUOUS:
            case AP_PAIR_OWNER_UNKNOWN:
            case AP_PAIR_CHANGED:
            case AP_PAIR_SCOPE_UNKNOWN:
                return first;
            default:
                return AP_PAIR_SCOPE_UNKNOWN;
            }
        }
        if (first==AP_PAIR_SELECTED && (!current.id || !current.pcb_generation))
            return AP_PAIR_SCOPE_UNKNOWN;
        if (anchored) {
            if (first!=anchor_status ||
                (first==AP_PAIR_SELECTED && !ap_pair_same_identity(&anchor,&current)))
                return AP_PAIR_CHANGED;
        } else {
            anchor_status=first;
            if (first==AP_PAIR_SELECTED) anchor=current;
            anchored=1;
        }

        uint64_t generation=0;
        int second=supplementary(context,first==AP_PAIR_SELECTED ? &current : NULL,&generation);
        if (second==AP_PAIR_SUPP_ACQUISITION_UNSTABLE) continue;
        if (second!=AP_PAIR_SUPP_CONSISTENT) return AP_PAIR_SCOPE_UNKNOWN;
        if ((first==AP_PAIR_SELECTED && !generation) ||
            (first==AP_PAIR_ABSENT && generation))
            return AP_PAIR_SCOPE_UNKNOWN;
        *scope_generation=generation;
        return first;
    }
    return AP_PAIR_SCOPE_UNKNOWN;
}
#endif
