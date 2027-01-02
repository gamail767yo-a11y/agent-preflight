/* Native test-owned Network.framework listener. Literal IPv4 loopback only;
 * never browses, registers Bonjour, binds a public interface or contacts an
 * external service. API use alone does not establish its underlying stack. */
#include <Network/Network.h>
#include <dispatch/dispatch.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    nw_parameters_t params=nw_parameters_create_secure_tcp(
        NW_PARAMETERS_DISABLE_PROTOCOL,NW_PARAMETERS_DEFAULT_CONFIGURATION);
    if(!params)return 2;
    nw_endpoint_t endpoint=nw_endpoint_create_host("127.0.0.1","0");
    if(!endpoint)return 2;
    nw_parameters_set_local_endpoint(params,endpoint);
    nw_listener_t listener=nw_listener_create(params);
    if(!listener)return 3;
    dispatch_semaphore_t ready=dispatch_semaphore_create(0);
    dispatch_queue_t queue=dispatch_queue_create("test.own.nw.listener",DISPATCH_QUEUE_SERIAL);
    if(!ready||!queue)return 3;
    nw_listener_set_queue(listener,queue);
    nw_listener_set_state_changed_handler(listener,^(nw_listener_state_t state,nw_error_t error){
        (void)error;
        if(state==nw_listener_state_ready)dispatch_semaphore_signal(ready);
        else if(state==nw_listener_state_failed)exit(4);
    });
    nw_listener_set_new_connection_handler(listener,^(nw_connection_t connection){
        nw_connection_cancel(connection);
    });
    nw_listener_start(listener);
    if(dispatch_semaphore_wait(ready,dispatch_time(DISPATCH_TIME_NOW,5*NSEC_PER_SEC)))return 4;
    unsigned port=nw_listener_get_port(listener);
    if(!port||port>65535)return 5;
    printf("%u\n",port);fflush(stdout);
    char c;
    (void)read(STDIN_FILENO,&c,1);
    nw_listener_cancel(listener);
    return 0;
}
