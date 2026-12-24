// Synthetic parser-only fixtures: no live process enumeration or socket access.
#include "../proc_darwin_preview_darwin.c"
#include <stdio.h>

static struct xinpgen head;
static struct xtcpcb64 first, second;
static struct xinpgen tail;
static unsigned char data[sizeof(head) + 2*sizeof(first) + sizeof(tail)];

static void reset(void) {
    memset(&head, 0, sizeof(head));
    memset(&first, 0, sizeof(first));
    head.xig_len=sizeof(head); head.xig_count=1; head.xig_gen=10; head.xig_sogen=11;
    tail=head;
    first.xt_len=sizeof(first); first.t_state=TCPS_LISTEN;
    first.xt_inpcb.inp_lport=htons(34567);
    first.xt_inpcb.inp_gencnt=5;
    first.xt_inpcb.inp_vflag=INP_IPV4;
    uint32_t addr=htonl(INADDR_LOOPBACK);
    memcpy(&first.xt_inpcb.in6p_laddr.s6_addr[12], &addr, sizeof(addr));
    struct xsocket64 *so=&first.xt_inpcb.xi_socket;
    so->xso_len=sizeof(*so); so->xso_protocol=IPPROTO_TCP; so->so_type=SOCK_STREAM;
    so->xso_family=AF_INET; so->xso_so=1; so->so_uid=geteuid();
    second=first;
}

static size_t encode(int count, int footer) {
    size_t n=0;
    memcpy(data+n,&head,sizeof(head)); n+=sizeof(head);
    if(count>0){memcpy(data+n,&first,sizeof(first));n+=sizeof(first);}
    if(count>1){memcpy(data+n,&second,sizeof(second));n+=sizeof(second);}
    if(footer){memcpy(data+n,&tail,sizeof(tail));n+=sizeof(tail);}
    return n;
}

static void expect(const char *name, size_t n, int status) {
    struct selected_socket selected;
    int got=parse_table(data,n,34567,0,&selected);
    if(got!=status){fprintf(stderr,"%s: %d wanted %d\n",name,got,status);exit(1);}
    printf("PASS %s\n",name);
}

static void expect_inventory(const char *name,size_t n,int valid,size_t rows) {
    struct ap_n_bsd_row items[2];
    struct ap_n_bsd_key keys[2];
    uint64_t ids[2];
    struct ap_n_bsd_inventory inv={.items=items,.keys=keys,.ids=ids,.capacity=2};
    struct selected_socket selected;
    int status=parse_table_inventory(data,n,34567,0,&selected,&inv);
    if(status!=AP_OK || inv.valid!=valid ||
       (valid && (inv.rows!=rows || inv.count!=head.xig_count ||
        inv.pcb_epoch!=head.xig_gen || inv.socket_epoch!=head.xig_sogen ||
        inv.items[0].id!=1 || inv.items[0].pcb_generation!=5 ||
        inv.items[0].port!=34567 || inv.items[0].peer!=0 ||
        inv.items[0].family!=AF_INET || inv.items[0].flags!=INP_IPV4 ||
        inv.items[0].state!=TCPS_LISTEN || inv.items[0].type!=SOCK_STREAM ||
        inv.items[0].protocol!=IPPROTO_TCP || inv.items[0].uid!=geteuid() ||
        inv.items[0].address[12]!=127 || inv.items[0].address[15]!=1 ||
        !ap_n_zero(inv.items[0].foreign,16)))){
        fprintf(stderr,"%s: unexpected normalized inventory\n",name);exit(1);
    }
    if(valid && rows==2 && (inv.items[1].state!=TCPS_ESTABLISHED ||
        inv.items[1].peer!=12345 || inv.items[1].port!=34568 ||
        inv.items[1].foreign[12]!=127 || inv.items[1].foreign[15]!=2 ||
        inv.items[1].pcb_generation!=6 || inv.items[1].id!=2)){
        fprintf(stderr,"%s: second row normalization mismatch\n",name);exit(1);
    }
    printf("PASS %s\n",name);
}
static void make_second_connected(void) {
    head.xig_count=tail.xig_count=2;
    second.xt_inpcb.inp_lport=htons(34568);
    second.xt_inpcb.inp_fport=htons(12345);
    second.xt_inpcb.inp_gencnt=6;
    second.xt_inpcb.xi_socket.xso_so=2;
    second.t_state=TCPS_ESTABLISHED;
    uint32_t peer=htonl(0x7f000002);
    memcpy(&second.xt_inpcb.in6p_faddr.s6_addr[12],&peer,sizeof(peer));
}

int main(void) {
    reset(); expect("valid-zero-inner-length",encode(1,1),AP_OK);
    reset(); first.xt_inpcb.xi_len=sizeof(first.xt_inpcb);expect("valid-explicit-inner-length",encode(1,1),AP_OK);
    reset(); first.xt_inpcb.xi_len=1;expect("wrong-inner-length",encode(1,1),AP_SCOPE_UNKNOWN);
    reset(); first.xt_inpcb.xi_socket.xso_len--;expect("wrong-socket-length",encode(1,1),AP_SCOPE_UNKNOWN);
    reset(); first.xt_len=1;expect("wrong-record-length",encode(1,1),AP_SCOPE_UNKNOWN);
    reset(); expect("missing-footer",encode(1,0),AP_SCOPE_UNKNOWN);
    reset(); expect("truncated-footer",encode(1,1)-1,AP_SCOPE_UNKNOWN);
    reset(); head.xig_len--;expect("wrong-header-size",encode(1,1),AP_SCOPE_UNKNOWN);
    reset(); tail.xig_gen++;expect("pcb-generation-changed",encode(1,1),AP_TABLE_UNSTABLE);
    reset(); tail.xig_sogen++;expect("socket-generation-changed",encode(1,1),AP_TABLE_UNSTABLE);
    reset(); tail.xig_count=AP_MAX_ROWS+1;expect("impossible-footer-count-is-malformed",encode(1,1),AP_SCOPE_UNKNOWN);
    reset(); head.xig_count=tail.xig_count=2;expect("duplicate-identical-target",encode(2,1),AP_AMBIGUOUS);
    reset(); head.xig_count=tail.xig_count=2;second.xt_inpcb.xi_socket.xso_so=2;expect("different-target-socket",encode(2,1),AP_AMBIGUOUS);
    reset(); expect("too-many-rows",encode(2,1),AP_SCOPE_UNKNOWN);
    reset(); head.xig_count=tail.xig_count=2;expect("dead-row-exclusion",encode(1,1),AP_OK);
    reset(); first.xt_inpcb.inp_lport=htons(34568);expect("different-port",encode(1,1),AP_NO_LISTENER);
    reset(); first.xt_inpcb.xi_socket.so_uid=geteuid()+1;expect("other-uid",encode(1,1),AP_OWNER_UNKNOWN);
    reset(); first.xt_inpcb.xi_socket.xso_so=0;expect("opaque-id-missing",encode(1,1),AP_OWNER_UNKNOWN);
    reset(); head.xig_count=0;expect("zero-header-only",encode(0,0),AP_NO_LISTENER);
    reset(); expect("nonzero-header-only",encode(0,0),AP_SCOPE_UNKNOWN);
    reset();expect_inventory("primary SDK normalization",encode(1,1),1,1);
    reset();head.xig_count=tail.xig_count=2;expect_inventory("primary known-count deficit",encode(1,1),1,1);
    reset();make_second_connected();expect_inventory("primary unrelated connected normalization",encode(2,1),1,2);
    reset();make_second_connected();second.xt_inpcb.inp_gencnt=5;expect_inventory("primary duplicate generation invalidates proof",encode(2,1),0,0);
    reset();make_second_connected();second.xt_inpcb.xi_socket.xso_so=1;expect_inventory("primary duplicate ID invalidates proof",encode(2,1),0,0);
    return 0;
}
