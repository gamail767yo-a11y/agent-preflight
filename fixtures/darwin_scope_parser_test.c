/* Synthetic byte fixtures for the veto-only profile. Portable by design;
 * compiling/running here does not validate real Darwin kernel structures.
 * No sockets, processes, OS calls or raw live table contents. */
#include "../proc_darwin_scope_parser.h"
#include <stdio.h>
#include <stdlib.h>

enum { ROW = 616, PORT = 34567 };
static unsigned char data[2*AP_N_HEADER+3*ROW];
static struct ap_n_expected want4={.id=1000,.pcb_generation=50,.uid=501,
    .family=AP_N_AF_INET,.flags=AP_N_IPV4,.address={0,0,0,0,0,0,0,0,0,0,0,0,127,0,0,1}};
static struct ap_n_expected want6={.id=1001,.pcb_generation=51,.uid=501,
    .family=AP_N_AF_INET6,.flags=AP_N_IPV6,.address={0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1}};
static unsigned cases;

static void le16(unsigned char *p,uint16_t v){p[0]=(unsigned char)v;p[1]=(unsigned char)(v>>8);}
static void be16(unsigned char *p,uint16_t v){p[0]=(unsigned char)(v>>8);p[1]=(unsigned char)v;}
static void le32(unsigned char *p,uint32_t v){for(unsigned i=0;i<4;i++)p[i]=(unsigned char)(v>>(8*i));}
static void le64(unsigned char *p,uint64_t v){for(unsigned i=0;i<8;i++)p[i]=(unsigned char)(v>>(8*i));}
static unsigned char *row(size_t index){return data+AP_N_HEADER+index*ROW;}
static unsigned char *sock(size_t index){return row(index)+AP_N_INPCB;}
static unsigned char *tcp(size_t index){return row(index)+AP_N_INPCB+AP_N_SOCKET+AP_N_RCVBUF+AP_N_SNDBUF+AP_N_STATS;}

static void make_row(size_t index,const struct ap_n_expected *e) {
    unsigned char *p=row(index),*ip=p;
    const unsigned sizes[]={104,104,32,32,136,204},kinds[]={16,1,2,4,8,32};
    for(unsigned i=0;i<6;i++) {
        le32(p,sizes[i]);le32(p+4,kinds[i]);p+=(sizes[i]+7u)&~7u;
    }
    be16(ip+18,PORT);le64(ip+28,e->pcb_generation);
    ip[44]=(unsigned char)e->flags;memcpy(ip+64,e->address,16);
    unsigned char *s=sock(index);
    le64(s+8,e->id);le16(s+16,1);le32(s+36,6);le32(s+40,e->family);
    le32(s+64,e->uid);le64(s+76,70);
    le32(tcp(index)+36,1);
}

static size_t reset(unsigned count) {
    memset(data,0,sizeof(data));
    le32(data,AP_N_HEADER);le32(data+4,count);
    le64(data+8,100);le64(data+16,120);
    if(count) {
        memcpy(data+AP_N_HEADER+count*ROW,data,AP_N_HEADER);
        make_row(0,&want4);
        for(unsigned i=1;i<count;i++)make_row(i,&want6);
        return 2*AP_N_HEADER+count*ROW;
    }
    return AP_N_HEADER;
}

static void run(const char *name,size_t len,int ipv6,const struct ap_n_expected *e,int status) {
    uint64_t generation=999;
    int result=ap_n_parse(data,len,PORT,ipv6,e,&generation);
    uint64_t want_gen=status==AP_N_CONSISTENT && e ? 70 : 0;
    if(result!=status || generation!=want_gen) {
        fprintf(stderr,"%s: result=%d expected=%d generation=%llu expected=%llu\n",
            name,result,status,(unsigned long long)generation,(unsigned long long)want_gen);
        exit(1);
    }
    cases++;printf("PASS %s\n",name);
}
static void version(const char *v,size_t len,int status){
    if(ap_n_profile_version(v,len)!=status){fputs("version-profile failure\n",stderr);exit(1);}
    cases++;puts("PASS version-profile");
}
#define V4(name,stmt,status) do{size_t n=reset(1);stmt;run(name,n,0,&want4,status);}while(0)
#define TWO(name,stmt,status) do{size_t n=reset(2);stmt;run(name,n,0,&want4,status);}while(0)

/* Independently constructed normalized BSD prefix; never call the _n
 * decoder to fabricate expected BSD fields. */
static struct ap_n_bsd_row primary_rows[3];
static struct ap_n_bsd_key primary_keys[3];
static uint64_t primary_ids[3];
static struct ap_n_bsd_inventory primary;
static struct ap_n_bsd_row primary_row(const struct ap_n_expected *e) {
    struct ap_n_bsd_row r={.id=e->id,.pcb_generation=e->pcb_generation,
        .uid=e->uid,.family=e->family,.flags=e->flags,.type=1,.protocol=6,
        .state=1,.port=PORT,.peer=0};
    memcpy(r.address,e->address,16);
    return r;
}
static size_t reconciled_fixture(void) {
    size_t n=reset(3);
    // Header counts one omitted BSD PCB plus one extra provider; body has
    // exact two visible BSD rows and one complete extra group.
    le32(data+4,4);le32(data+n-AP_N_HEADER+4,4);
    struct ap_n_expected extra=want6;
    extra.id=9000;extra.pcb_generation=90;
    make_row(2,&extra);be16(row(2)+18,PORT+1);
    memset(&primary,0,sizeof(primary));
    primary.items=primary_rows;primary.keys=primary_keys;primary.ids=primary_ids;
    primary.capacity=3;primary.rows=2;primary.count=3;primary.pcb_epoch=100;primary.socket_epoch=120;
    primary_rows[0]=primary_row(&want4);primary_rows[1]=primary_row(&want6);
    primary.valid=ap_n_bsd_finish(&primary);
    if(!primary.valid){fputs("failed constructing independent BSD prefix\n",stderr);exit(1);}
    return n;
}
static void run_reconciled(const char *name,size_t len,const struct ap_n_expected *e,int status) {
    uint64_t generation=999;
    int result=ap_n_parse_with_bsd(data,len,PORT,0,e,&primary,&generation);
    uint64_t want_gen=status==AP_N_CONSISTENT && e ? 70 : 0;
    if(result!=status || generation!=want_gen){
        fprintf(stderr,"%s: result=%d wanted=%d generation=%llu wanted=%llu\n",name,result,status,
          (unsigned long long)generation,(unsigned long long)want_gen);
        exit(1);
    }
    cases++;printf("PASS %s\n",name);
}
#define REC(name,stmt,status) do{size_t n=reconciled_fixture();stmt;run_reconciled(name,n,&want4,status);}while(0)

int main(void) {
    size_t n;
    V4("valid exact IPv4",,AP_N_CONSISTENT);
    n=reset(1);make_row(0,&want6);run("valid exact IPv6",n,1,&want6,AP_N_CONSISTENT);
    TWO("separate IPv6 at same numeric port",,AP_N_CONSISTENT);
    n=reset(2);run("separate IPv4 at same numeric port",n,1,&want6,AP_N_CONSISTENT);
    n=reset(1);struct ap_n_expected wildcard=want4;memset(wildcard.address,0,16);make_row(0,&wildcard);run("exact IPv4 wildcard",n,0,&wildcard,AP_N_CONSISTENT);
    n=reset(1);wildcard=want6;memset(wildcard.address,0,16);make_row(0,&wildcard);run("exact IPv6 wildcard",n,1,&wildcard,AP_N_CONSISTENT);
    TWO("other port irrelevant",be16(row(1)+18,PORT+1),AP_N_CONSISTENT);
    TWO("other IPv4 address irrelevant",make_row(1,&want4);le64(sock(1)+8,1002);row(1)[76]=192,AP_N_CONSISTENT);
    TWO("known connected own endpoint",make_row(1,&want4);le64(sock(1)+8,1002);be16(row(1)+16,54321);row(1)[60]=127;row(1)[63]=1;le32(tcp(1)+36,4),AP_N_CONSISTENT);
    TWO("non-listener without foreign address",make_row(1,&want4);le64(sock(1)+8,1002);be16(row(1)+16,54321);le32(tcp(1)+36,4),AP_N_VETO);
    TWO("non-listener without identity",make_row(1,&want4);le64(sock(1)+8,0);be16(row(1)+16,54321);row(1)[60]=127;le32(tcp(1)+36,4),AP_N_VETO);
    TWO("non-listener future generation",make_row(1,&want4);le64(sock(1)+8,1002);le64(row(1)+28,101);be16(row(1)+16,54321);row(1)[60]=127;le32(tcp(1)+36,4),AP_N_VETO);
    TWO("non-listener with filter",make_row(1,&want4);le64(sock(1)+8,1002);be16(row(1)+16,54321);row(1)[60]=127;le32(tcp(1)+36,4);le32(sock(1)+100,8),AP_N_VETO);
    TWO("closed state with peer not trusted",make_row(1,&want4);le64(sock(1)+8,1002);be16(row(1)+16,54321);row(1)[60]=127;le32(tcp(1)+36,0),AP_N_VETO);
    n=reset(0);run("zero header-only no BSD selection",n,0,NULL,AP_N_CONSISTENT);
    n=reset(0);memcpy(data+AP_N_HEADER,data,AP_N_HEADER);run("zero-count unexpected footer",n+AP_N_HEADER,0,NULL,AP_N_VETO);
    n=reset(0);run("missing selected BSD record",n,0,&want4,AP_N_VETO);
    n=reset(1);run("base absent alternate relevant",n,0,NULL,AP_N_VETO);
    n=reset(1);be16(row(0)+18,PORT+1);run("base absent unrelated port",n,0,NULL,AP_N_CONSISTENT);
    n=reset(1);make_row(0,&want6);run("base absent separate IPv6",n,0,NULL,AP_N_CONSISTENT);
    V4("socket ID at wrong port",be16(row(0)+18,PORT+1),AP_N_VETO);
    V4("socket ID at wrong address",row(0)[76]=192,AP_N_VETO);
    V4("missing socket ID",le64(sock(0)+8,0),AP_N_VETO);
    V4("wrong socket ID",le64(sock(0)+8,2000),AP_N_VETO);
    V4("wrong effective owner UID",le32(sock(0)+64,0),AP_N_VETO);
    V4("wrong PCB generation",le64(row(0)+28,49),AP_N_VETO);
    V4("zero PCB generation",le64(row(0)+28,0),AP_N_VETO);
    V4("future PCB generation",le64(row(0)+28,101),AP_N_VETO);
    V4("zero scope generation",le64(sock(0)+76,0),AP_N_VETO);
    V4("future scope generation",le64(sock(0)+76,121),AP_N_VETO);
    V4("filter attached",le32(sock(0)+100,1),AP_N_VETO);
    V4("flow-divert attached",le32(sock(0)+100,8),AP_N_VETO);
    V4("unknown filter bit",le32(sock(0)+100,0x80000000u),AP_N_VETO);
    V4("non-stream record",le16(sock(0)+16,2),AP_N_VETO);
    V4("non-TCP record",le32(sock(0)+36,17),AP_N_VETO);
    V4("unknown family",le32(sock(0)+40,99),AP_N_VETO);
    V4("wrong IPv4 flags",row(0)[44]=2,AP_N_VETO);
    V4("IPv4 nonzero padding",row(0)[64]=1,AP_N_VETO);
    V4("unknown TCP state",le32(tcp(0)+36,99),AP_N_VETO);
    V4("LISTEN with peer port",be16(row(0)+16,12345),AP_N_VETO);
    V4("LISTEN with peer address",row(0)[60]=127,AP_N_VETO);
    TWO("duplicate exact selected row",make_row(1,&want4),AP_N_VETO);
    TWO("different listener same endpoint",make_row(1,&want4);le64(sock(1)+8,1002),AP_N_VETO);
    TWO("selected socket ID on other port",make_row(1,&want4);be16(row(1)+18,PORT+1),AP_N_VETO);
    TWO("selected socket ID on opposite family",le64(sock(1)+8,want4.id),AP_N_VETO);
    TWO("IPv6 wildcard possibly overlaps IPv4",memset(row(1)+64,0,16),AP_N_VETO);
    TWO("mapped IPv6 possibly overlaps IPv4",memset(row(1)+64,0,16);row(1)[74]=0xff;row(1)[75]=0xff;row(1)[76]=127;row(1)[79]=1;row(1)[44]=7,AP_N_VETO);
    n=reset(1);make_row(0,&want6);row(0)[44]=1;run("native IPv6 with contradictory flags",n,1,&want6,AP_N_VETO);
    n=reset(1);make_row(0,&want6);row(0)[44]=6;run("native IPv6 with mapped bit",n,1,&want6,AP_N_VETO);
    n=reset(1);run("truncated footer",n-1,0,&want4,AP_N_VETO);
    n=reset(1);run("absent footer",n-AP_N_HEADER,0,&want4,AP_N_VETO);
    n=reset(1);run("trailing data",n+1,0,&want4,AP_N_VETO);
    V4("wrong record kind",le32(row(0)+4,2),AP_N_VETO);
    V4("unknown record size",le32(row(0),105),AP_N_VETO);
    V4("zero record size",le32(row(0),0),AP_N_VETO);
    V4("oversized record",le32(row(0),UINT32_MAX),AP_N_VETO);
    V4("wrong header size",le32(data,23),AP_N_VETO);
    V4("count above limit",le32(data+4,AP_N_MAX_ROWS+1u),AP_N_VETO);
    V4("count upper bound with missing rows",le32(data+4,2);le32(data+n-AP_N_HEADER+4,2),AP_N_VETO);
    V4("zero count with rows",le32(data+4,0);le32(data+n-AP_N_HEADER+4,0),AP_N_VETO);
    V4("footer count changed",le32(data+n-AP_N_HEADER+4,2),AP_N_UNSTABLE);
    V4("PCB epoch changed",le64(data+n-AP_N_HEADER+8,101),AP_N_UNSTABLE);
    V4("socket epoch changed",le64(data+n-AP_N_HEADER+16,121),AP_N_UNSTABLE);
    TWO("second row malformed after candidate",le32(row(1)+4,255),AP_N_VETO);
    n=reset(1);run("partial six-record row",AP_N_HEADER+AP_N_INPCB+AP_N_HEADER,0,&want4,AP_N_VETO);
    n=reset(1);run("zero input size",0,0,&want4,AP_N_VETO);
    n=reset(1);run("oversize input claim",AP_N_MAX_TABLE+1u,0,&want4,AP_N_VETO);
    version("24.6.0",sizeof("24.6.0"),1);
    version("25.4.0",sizeof("25.4.0"),1);
    version("26.0.0",sizeof("26.0.0"),0);
    version("23.9.0",sizeof("23.9.0"),0);
    version("25.4.0-extra",sizeof("25.4.0-extra"),0);
    version("25.4",sizeof("25.4"),0);
    version("25..0",sizeof("25..0"),0);
    version("25.4.0",sizeof("25.4.0")-1,0);
    /* Every prefix of an otherwise valid row must be non-authoritative.
     * Test all exact truncation offsets, including the header/footer and
     * aligned padding, under sanitizers in the portable harness. */
    n=reset(1);
    for(size_t cut=0;cut<n;cut++) {
        uint64_t gen=999;
        if(ap_n_parse(data,cut,PORT,0,&want4,&gen)==AP_N_CONSISTENT || gen) {
            fputs("truncated-prefix false consistency\n",stderr);return 1;
        }
    }
    cases++;puts("PASS exhaustive valid-snapshot truncation prefixes");
    n=reset(1);
    uint64_t gen=999;
    if(ap_n_parse(data,n,0,0,&want4,&gen)!=AP_N_VETO || gen ||
       ap_n_parse(data,n,PORT,2,&want4,&gen)!=AP_N_VETO || gen ||
       ap_n_parse(data,n,PORT,0,&want4,NULL)!=AP_N_VETO) return 1;
    cases++;puts("PASS invalid parser inputs");
    REC("explained BSD deficit with exact prefix and one extra",,AP_N_CONSISTENT);
    REC("unexplained count mismatch despite equal selected row",le32(data+4,5);le32(data+n-AP_N_HEADER+4,5),AP_N_VETO);
    REC("prefix order mismatch",make_row(0,&want6);make_row(1,&want4),AP_N_VETO);
    REC("unrelated prefix UID mismatch",le32(sock(1)+64,600),AP_N_VETO);
    REC("unrelated prefix PCB generation mismatch",le64(row(1)+28,52),AP_N_VETO);
    REC("unrelated prefix socket ID mismatch",le64(sock(1)+8,1100),AP_N_VETO);
    REC("unrelated prefix local port mismatch",be16(row(1)+18,PORT+1),AP_N_VETO);
    REC("unrelated prefix peer port mismatch",be16(row(1)+16,1234),AP_N_VETO);
    REC("unrelated prefix local address mismatch",row(1)[79]=2,AP_N_VETO);
    REC("unrelated prefix foreign address mismatch",row(1)[63]=1,AP_N_VETO);
    REC("unrelated prefix TCP state mismatch",le32(tcp(1)+36,4),AP_N_VETO);
    REC("unrelated prefix family mismatch",le32(sock(1)+40,2),AP_N_VETO);
    REC("unrelated prefix flags mismatch",row(1)[44]=3,AP_N_VETO);
    REC("unrelated prefix type mismatch",le16(sock(1)+16,2),AP_N_VETO);
    REC("unrelated prefix protocol mismatch",le32(sock(1)+36,17),AP_N_VETO);
    REC("invalid primary snapshot",primary.valid=0,AP_N_VETO);
    REC("primary PCB epoch differs with all other checks complete",primary.pcb_epoch++,AP_N_UNSTABLE);
    REC("primary socket epoch differs with all other checks complete",primary.socket_epoch++,AP_N_UNSTABLE);
    REC("primary count exceeds supplemental",primary.count=5,AP_N_VETO);
    REC("primary row count exceeds capacity",primary.rows=4,AP_N_VETO);
    REC("primary missing sorted ID proof",primary.ids=NULL,AP_N_VETO);
    REC("primary missing normalized row proof",primary.items=NULL,AP_N_VETO);
    REC("duplicate BSD generation in extra provider",le64(row(2)+28,want6.pcb_generation),AP_N_VETO);
    REC("duplicate BSD ID in extra provider",le64(sock(2)+8,want6.id),AP_N_VETO);
    REC("duplicate unrelated BSD row in extra provider",make_row(2,&want6),AP_N_VETO);
    REC("alternate relevant listener despite matching prefix",make_row(2,&want4);le64(sock(2)+8,9000);le64(row(2)+28,90),AP_N_VETO);
    REC("relevant selected filter despite matching prefix",le32(sock(0)+100,8),AP_N_VETO);
    REC("unknown extra record kind despite matching prefix",le32(row(2)+4,64),AP_N_VETO);
    REC("complete supplemental view preserves original independent decision",le32(data+4,3);le32(data+n-AP_N_HEADER+4,3);primary.valid=0,AP_N_CONSISTENT);
    // The primary inventory finalizer must never certify duplicated or
    // unbounded identity. Zero ID is allowed only as a socketless marker.
    n=reconciled_fixture();primary_rows[1].pcb_generation=primary_rows[0].pcb_generation;
    primary.valid=ap_n_bsd_finish(&primary);
    run_reconciled("duplicate primary PCB generation",n,&want4,AP_N_VETO);
    n=reconciled_fixture();primary_rows[1].id=primary_rows[0].id;
    primary.valid=ap_n_bsd_finish(&primary);
    run_reconciled("duplicate primary socket identity",n,&want4,AP_N_VETO);
    n=reconciled_fixture();primary_rows[1].pcb_generation=0;
    primary.valid=ap_n_bsd_finish(&primary);
    run_reconciled("missing primary PCB generation",n,&want4,AP_N_VETO);
    n=reconciled_fixture();primary_rows[1].pcb_generation=101;
    primary.valid=ap_n_bsd_finish(&primary);
    run_reconciled("future primary PCB generation",n,&want4,AP_N_VETO);
    n=reset(1);be16(row(0)+18,PORT+1);le32(data+4,3);le32(data+n-AP_N_HEADER+4,3);
    memset(&primary,0,sizeof(primary));primary.count=2;primary.pcb_epoch=100;primary.socket_epoch=120;
    primary.valid=ap_n_bsd_finish(&primary);
    run_reconciled("no BSD rows with accounted excluded rows and unrelated provider",n,NULL,AP_N_CONSISTENT);
    n=reset(1);le32(data+4,3);le32(data+n-AP_N_HEADER+4,3);
    run_reconciled("no BSD rows cannot hide a relevant provider",n,NULL,AP_N_VETO);
    REC("epoch mismatch cannot retry a prefix contradiction",primary.pcb_epoch++;le32(sock(1)+64,600),AP_N_VETO);
    REC("epoch mismatch cannot retry a count contradiction",primary.pcb_epoch++;primary.count++,AP_N_VETO);
    REC("epoch mismatch cannot retry relevant filter",primary.pcb_epoch++;le32(sock(0)+100,8),AP_N_VETO);
    REC("epoch mismatch cannot retry unknown extra provider shape",primary.pcb_epoch++;le32(row(2)+4,64),AP_N_VETO);
    REC("epoch mismatch cannot retry missing primary proof",primary.pcb_epoch++;primary.valid=0,AP_N_VETO);
    REC("epoch mismatch cannot retry alternate relevant listener",primary.pcb_epoch++;make_row(2,&want4);le64(sock(2)+8,9000);le64(row(2)+28,90),AP_N_VETO);
    V4("impossible footer count is malformed",le32(data+n-AP_N_HEADER+4,AP_N_MAX_ROWS+1u),AP_N_VETO);
    printf("%u supplemental parser assertions evaluated PASS\n",cases);
    return cases==119 ? 0 : 1;
}
