#include "classify.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

static ap_row row(unsigned family, const unsigned char *address, uint16_t p, unsigned state, unsigned pid) {
    ap_row r={0};
    r.family=family; memcpy(r.addr,address,family==AP_V4?4:16);
    r.port=p; r.state=state; r.pid=pid;
    return r;
}
static ap_snapshot complete(void) { ap_snapshot s={0}; s.complete4=s.complete6=1; return s; }
int main(void) {
    static const unsigned char v4[]={127,0,0,1}, v4other[]={127,0,0,2}, zero[16]={0};
    static const unsigned char v6[16]={0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    static const unsigned char mapped[16]={0,0,0,0,0,0,0,0,0,0,255,255,127,0,0,1};
    static const unsigned char mappedzero[16]={0,0,0,0,0,0,0,0,0,0,255,255,0,0,0,0};
    unsigned f=0; uint16_t p=0;
    assert(ap_parse_endpoint("127.0.0.1","3000",&f,&p)&&f==4&&p==3000);
    assert(ap_parse_endpoint("::1","65535",&f,&p)&&f==6&&p==65535);
    assert(!ap_parse_endpoint("localhost","3000",&f,&p));
    assert(!ap_parse_endpoint("127.0.0.2","3000",&f,&p));
    assert(!ap_parse_endpoint("::1","65536",&f,&p));
    assert(!ap_parse_endpoint("::1","0",&f,&p));
    assert(!ap_parse_endpoint("::1","-1",&f,&p));
    assert(!ap_parse_endpoint("::1"," 3000",&f,&p));
    assert(ap_table_fits(52,4,24,2));
    assert(!ap_table_fits(51,4,24,2));
    assert(!ap_table_fits(4,8,24,0));
    assert(!ap_table_fits(20,4,24,SIZE_MAX));
    assert(!ap_table_fits(20,4,0,0));
    ap_snapshot a=complete(), b=a;
    assert(ap_classify(&a,&b)==AP_NO_VISIBLE);
    b.complete6=0; assert(ap_classify(&a,&b)==AP_SCOPE_UNKNOWN);
    ap_row r=row(AP_V4,v4,3000,2,1234);
    ap_add(&a,AP_V4,3000,&r); b=a;
    assert(ap_classify(&a,&b)==AP_BIND_CONTEXT_OBSERVED);
    b.binder=4321; assert(ap_classify(&a,&b)==AP_CHANGED);
    b=a; b.exact=0; b.binder=0; assert(ap_classify(&a,&b)==AP_CHANGED);
    ap_add(&a,AP_V4,3000,&r); b=a;
    assert(a.exact==2 && ap_classify(&a,&b)==AP_AMBIGUOUS);
    a=complete(); r.pid=0; ap_add(&a,AP_V4,3000,&r); b=a;
    assert(ap_classify(&a,&b)==AP_BINDER_UNAVAILABLE);
    r=row(AP_V4,v4other,3000,2,1234); a=complete();ap_add(&a,AP_V4,3000,&r); b=a;
    assert(ap_classify(&a,&b)==AP_NO_VISIBLE);
    r=row(AP_V4,v4,3001,2,1234); a=complete();ap_add(&a,AP_V4,3000,&r); b=a;
    assert(ap_classify(&a,&b)==AP_NO_VISIBLE);
    r=row(AP_V4,zero,3000,2,1234); a=complete();ap_add(&a,AP_V4,3000,&r); b=a;
    assert(ap_classify(&a,&b)==AP_AMBIGUOUS);
    r=row(AP_V6,zero,3000,2,1234); a=complete();ap_add(&a,AP_V4,3000,&r); b=a;
    assert(ap_classify(&a,&b)==AP_AMBIGUOUS);
    r=row(AP_V6,mapped,3000,2,1234); a=complete();ap_add(&a,AP_V4,3000,&r); b=a;
    assert(ap_classify(&a,&b)==AP_AMBIGUOUS);
    r=row(AP_V6,mappedzero,3000,2,1234); a=complete();ap_add(&a,AP_V4,3000,&r); b=a;
    assert(ap_classify(&a,&b)==AP_AMBIGUOUS);
    r=row(AP_V6,mapped,3000,2,1234); a=complete();ap_add(&a,AP_V6,3000,&r); b=a;
    assert(ap_classify(&a,&b)==AP_NO_VISIBLE);
    r=row(AP_V6,v6,3000,2,1234); a=complete();ap_add(&a,AP_V4,3000,&r); b=a;
    assert(ap_classify(&a,&b)==AP_NO_VISIBLE);
    a=complete();ap_add(&a,AP_V6,3000,&r); b=a;
    assert(ap_classify(&a,&b)==AP_BIND_CONTEXT_OBSERVED);
    r.scope=1; a=complete();ap_add(&a,AP_V6,3000,&r); b=a;
    assert(ap_classify(&a,&b)==AP_SCOPE_UNKNOWN);
    r=row(AP_V4,v4,3000,6,1234);a=complete();ap_add(&a,AP_V4,3000,&r); b=a;
    assert(ap_classify(&a,&b)==AP_SCOPE_UNKNOWN);
    for (int i=AP_INVALID_INPUT; i<=AP_BIND_CONTEXT_OBSERVED; ++i) {
        assert(ap_exit_code((enum ap_reason)i)==2);
        assert(ap_reason_string((enum ap_reason)i)!=NULL);
    }
    assert(ap_classify(NULL,&b)==AP_SCOPE_UNKNOWN);
    puts("classifier: 34 assertion sites, 46 assertions evaluated PASS");
    return 0;
}
