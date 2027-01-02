/* Pure callback policy fixtures. No host inspection, clocks, or sockets. */
#include "../proc_darwin_initial_pair.h"
#include <stdio.h>
#include <stdlib.h>

struct round {
    int primary, supplementary;
    struct ap_pair_identity identity;
    uint64_t generation;
};
struct scenario {
    struct round rounds[AP_PAIR_MAX_ATTEMPTS];
    unsigned primary_calls,supp_calls;
    int last_primary,already_supplemented;
};
static const struct ap_pair_identity base={
    .id=1000,.pcb_generation=55,.uid=501,.family=2,.flags=1,
    .address={0,0,0,0,0,0,0,0,0,0,0,0,127,0,0,1}
};
static unsigned cases;

static void fail(const char *reason) {
    fprintf(stderr,"%s\n",reason);exit(1);
}
static int primary(void *context,struct ap_pair_identity *out) {
    struct scenario *s=context;
    if(s->primary_calls>=AP_PAIR_MAX_ATTEMPTS)fail("exceeded whole-pair attempt budget");
    // Each new primary must precede its own supplemental observation.
    s->last_primary=(int)s->primary_calls++;
    s->already_supplemented=0;
    *out=s->rounds[s->last_primary].identity;
    return s->rounds[s->last_primary].primary;
}
static int supplementary(void *context,const struct ap_pair_identity *observed,uint64_t *generation) {
    struct scenario *s=context;
    if(s->last_primary<0 || s->already_supplemented)fail("supplemental reused stale primary");
    const struct round *r=&s->rounds[s->last_primary];
    if ((r->primary==AP_PAIR_SELECTED && (!observed || !ap_pair_same_identity(observed,&r->identity))) ||
        (r->primary==AP_PAIR_ABSENT && observed) ||
        (r->primary!=AP_PAIR_SELECTED && r->primary!=AP_PAIR_ABSENT))
        fail("supplemental called without correct stable primary");
    if(*generation)fail("stale supplemental generation leaked into next attempt");
    s->supp_calls++;s->already_supplemented=1;
    *generation=r->generation;
    return r->supplementary;
}
static struct scenario fixture(void) {
    struct scenario s={.last_primary=-1};
    for (unsigned i=0;i<AP_PAIR_MAX_ATTEMPTS;i++)
        s.rounds[i]=(struct round){AP_PAIR_SELECTED,AP_PAIR_SUPP_CONSISTENT,base,77};
    return s;
}
static void verify(const char *name,struct scenario *s,int result,unsigned pc,unsigned sc,uint64_t expect_gen) {
    uint64_t gen=999;
    int got=ap_pair_initial(s,primary,supplementary,&gen);
    if(got!=result || s->primary_calls!=pc || s->supp_calls!=sc || gen!=expect_gen) {
        fprintf(stderr,"%s: result %d/%d primary %u/%u supplementary %u/%u gen %llu/%llu\n",
          name,got,result,s->primary_calls,pc,s->supp_calls,sc,
          (unsigned long long)gen,(unsigned long long)expect_gen);exit(1);
    }
    cases++;printf("PASS %s\n",name);
}
#define CASE(name,stmt,result,pc,sc,gen) do{struct scenario s=fixture();stmt;verify(name,&s,result,pc,sc,gen);}while(0)
#define PRIMARY(i,v) s.rounds[i].primary=(v)
#define SUPP(i,v) s.rounds[i].supplementary=(v)
#define GEN(i,v) s.rounds[i].generation=(v)

int main(void) {
    CASE("selected stable in one round",,AP_PAIR_SELECTED,1,1,77);
    CASE("absent stable in one round",PRIMARY(0,AP_PAIR_ABSENT);GEN(0,0),AP_PAIR_ABSENT,1,1,0);
    CASE("retry only typed primary instability",PRIMARY(0,AP_PAIR_ACQUISITION_UNSTABLE),AP_PAIR_SELECTED,2,1,77);
    CASE("supplemental unstable refreshes primary",SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE),AP_PAIR_SELECTED,2,2,77);
    CASE("supplemental unstable then primary unstable then consistent",SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);PRIMARY(1,AP_PAIR_ACQUISITION_UNSTABLE),AP_PAIR_SELECTED,3,2,77);
    CASE("all primary snapshots unstable",PRIMARY(0,AP_PAIR_ACQUISITION_UNSTABLE);PRIMARY(1,AP_PAIR_ACQUISITION_UNSTABLE);PRIMARY(2,AP_PAIR_ACQUISITION_UNSTABLE),AP_PAIR_SCOPE_UNKNOWN,3,0,0);
    CASE("all supplemental snapshots unstable",SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);SUPP(1,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);SUPP(2,AP_PAIR_SUPP_ACQUISITION_UNSTABLE),AP_PAIR_SCOPE_UNKNOWN,3,3,0);
    CASE("explicit supplemental veto terminal",SUPP(0,AP_PAIR_SUPP_VETO),AP_PAIR_SCOPE_UNKNOWN,1,1,0);
    CASE("initial scope unknown terminal",PRIMARY(0,AP_PAIR_SCOPE_UNKNOWN),AP_PAIR_SCOPE_UNKNOWN,1,0,0);
    CASE("primary ambiguity terminal",PRIMARY(0,AP_PAIR_AMBIGUOUS),AP_PAIR_AMBIGUOUS,1,0,0);
    CASE("primary owner unknown terminal",PRIMARY(0,AP_PAIR_OWNER_UNKNOWN),AP_PAIR_OWNER_UNKNOWN,1,0,0);
    CASE("primary changed terminal",PRIMARY(0,AP_PAIR_CHANGED),AP_PAIR_CHANGED,1,0,0);
    CASE("unknown primary code terminal",PRIMARY(0,12345),AP_PAIR_SCOPE_UNKNOWN,1,0,0);
    CASE("unknown supplementary code terminal",SUPP(0,12345),AP_PAIR_SCOPE_UNKNOWN,1,1,0);
    CASE("selected missing ID terminal",s.rounds[0].identity.id=0,AP_PAIR_SCOPE_UNKNOWN,1,0,0);
    CASE("selected missing generation terminal",s.rounds[0].identity.pcb_generation=0,AP_PAIR_SCOPE_UNKNOWN,1,0,0);
    CASE("consistent selected missing supplementary gen terminal",GEN(0,0),AP_PAIR_SCOPE_UNKNOWN,1,1,0);
    CASE("consistent absence unexpected supplementary gen terminal",PRIMARY(0,AP_PAIR_ABSENT),AP_PAIR_SCOPE_UNKNOWN,1,1,0);
    CASE("changed socket ID during retry",SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);s.rounds[1].identity.id++,AP_PAIR_CHANGED,2,1,0);
    CASE("changed PCB gen during retry",SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);s.rounds[1].identity.pcb_generation++,AP_PAIR_CHANGED,2,1,0);
    CASE("changed UID during retry",SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);s.rounds[1].identity.uid++,AP_PAIR_CHANGED,2,1,0);
    CASE("changed family during retry",SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);s.rounds[1].identity.family++,AP_PAIR_CHANGED,2,1,0);
    CASE("changed flags during retry",SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);s.rounds[1].identity.flags++,AP_PAIR_CHANGED,2,1,0);
    CASE("changed address during retry",SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);s.rounds[1].identity.address[15]++,AP_PAIR_CHANGED,2,1,0);
    CASE("selected disappeared during retry",SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);PRIMARY(1,AP_PAIR_ABSENT),AP_PAIR_CHANGED,2,1,0);
    CASE("absent became selected during retry",PRIMARY(0,AP_PAIR_ABSENT);SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE),AP_PAIR_CHANGED,2,1,0);
    CASE("stable absent anchor across retry",PRIMARY(0,AP_PAIR_ABSENT);SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);PRIMARY(1,AP_PAIR_ABSENT);GEN(1,0),AP_PAIR_ABSENT,2,2,0);
    CASE("anchor survives intervening unstable primary",SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);PRIMARY(1,AP_PAIR_ACQUISITION_UNSTABLE);s.rounds[2].identity.id++,AP_PAIR_CHANGED,3,1,0);
    CASE("absence anchor survives unstable primary",PRIMARY(0,AP_PAIR_ABSENT);SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);PRIMARY(1,AP_PAIR_ACQUISITION_UNSTABLE),AP_PAIR_CHANGED,3,1,0);
    CASE("later ambiguity terminal after retry",SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);PRIMARY(1,AP_PAIR_AMBIGUOUS),AP_PAIR_AMBIGUOUS,2,1,0);
    CASE("later supplementary veto terminal after retry",SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);SUPP(1,AP_PAIR_SUPP_VETO),AP_PAIR_SCOPE_UNKNOWN,2,2,0);
    CASE("retry resets stale generation",SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);GEN(0,99999);GEN(1,88),AP_PAIR_SELECTED,2,2,88);
    CASE("two unstable pairs then fresh third result",SUPP(0,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);SUPP(1,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);GEN(2,88),AP_PAIR_SELECTED,3,3,88);
    CASE("none of three null evidence rounds can elevate",PRIMARY(0,AP_PAIR_ACQUISITION_UNSTABLE);SUPP(1,AP_PAIR_SUPP_ACQUISITION_UNSTABLE);PRIMARY(2,AP_PAIR_SCOPE_UNKNOWN),AP_PAIR_SCOPE_UNKNOWN,3,1,0);
    struct scenario s=fixture();uint64_t g=99;
    if(ap_pair_initial(&s,NULL,supplementary,&g)!=AP_PAIR_SCOPE_UNKNOWN || g ||
       ap_pair_initial(&s,primary,NULL,&g)!=AP_PAIR_SCOPE_UNKNOWN || g ||
       ap_pair_initial(&s,primary,supplementary,NULL)!=AP_PAIR_SCOPE_UNKNOWN ||
       s.primary_calls || s.supp_calls)fail("invalid callback/outputs");
    cases++;puts("PASS invalid callback or output");
    printf("%u initial pair retry policy assertions evaluated PASS\n",cases);
    return cases==35 ? 0 : 1;
}
