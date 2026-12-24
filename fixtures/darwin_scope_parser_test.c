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
    printf("%u supplemental parser assertions evaluated PASS\n",cases);
    return cases==77 ? 0 : 1;
}
