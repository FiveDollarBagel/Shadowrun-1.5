/* DSG4: Own an event-based overlapped send's IPv4 destination until completion.
 * Wine 9 retains addr_ptr in async_send_ioctl. The translated stack sockaddr
 * in XWSASendTo must not escape into that asynchronous operation.
 * No routing, payload, admission, error suppression, or native game patch.
 * Callback sends and non-IPv4 calls preserve the previous path.
 */
#define DSG4_SEND_MAX 128
typedef struct {
    DWORD used, submitting, completed;
    SOCKET socket;
    void *ov;
    SOCKADDR_IN address;
} DSG4_SEND;
static DSG4_SEND g_dsg4_send[DSG4_SEND_MAX];
static volatile DWORD g_dsg4_lock;
static DWORD g_dsg4_held,g_dsg4_peak,g_dsg4_pending,g_dsg4_errors,g_dsg4_last_error;
static DWORD g_dsg4_reports,g_dsg4_report_pending,g_dsg4_report_errors;
static void dsg4_lock(void){while(__sync_lock_test_and_set(&g_dsg4_lock,1)){} }
static void dsg4_unlock(void){__sync_lock_release(&g_dsg4_lock);}
static DSG4_SEND *dsg4_claim(SOCKET s,void *ov,const SOCKADDR_IN *address,INT *error){
    DWORD i;DSG4_SEND *slot=0;
    dsg4_lock();
    for(i=0;i<DSG4_SEND_MAX;i++){
        if(g_dsg4_send[i].used && g_dsg4_send[i].socket==s && g_dsg4_send[i].ov==ov){
            *error=10037;dsg4_unlock();return 0; /* invalid concurrent reuse */
        }
        if(!g_dsg4_send[i].used && !slot)slot=&g_dsg4_send[i];
    }
    if(slot){
        slot->used=1;slot->submitting=1;slot->completed=0;
        slot->socket=s;slot->ov=ov;slot->address=*address;
        g_dsg4_held++;if(g_dsg4_held>g_dsg4_peak)g_dsg4_peak=g_dsg4_held;
    }else *error=10055; /* never overwrite an in-flight address */
    dsg4_unlock();return slot;
}
static void dsg4_release_locked(DSG4_SEND *slot){
    if(slot->completed && !slot->submitting){slot->used=0;g_dsg4_held--;}
}
static void dsg4_submitted(DSG4_SEND *slot,INT result,INT error){
    dsg4_lock();
    if(result==SOCKET_ERROR && error==997)g_dsg4_pending++;
    else slot->completed=1;
    slot->submitting=0;dsg4_release_locked(slot);dsg4_unlock();
}
static void dsg4_complete(SOCKET s,void *ov,BOOL result,INT error){
    DWORD i;
    if(!ov || (!result && (error==996 || error==997)))return;
    dsg4_lock();
    for(i=0;i<DSG4_SEND_MAX;i++)if(g_dsg4_send[i].used &&
       g_dsg4_send[i].socket==s && g_dsg4_send[i].ov==ov){
        if(!result){g_dsg4_errors++;g_dsg4_last_error=(DWORD)error;}
        g_dsg4_send[i].completed=1;dsg4_release_locked(&g_dsg4_send[i]);break;
    }
    dsg4_unlock();
}
static void dsg4_error(INT error){
    if(error==997 || error==996)return;
    dsg4_lock();g_dsg4_errors++;g_dsg4_last_error=(DWORD)error;dsg4_unlock();
}
static INT STDCALL dsg4_send(SOCKET s,void *bufs,DWORD cnt,DWORD *sent,DWORD flags,
                            const void *to,INT tolen,void *ov,void *cb){
    typedef void (STDCALL *DSG4_SET_ERROR)(INT);
    static P_WSASendTo f;
    static P_WSAGetLastError ge;
    static DSG4_SET_ERROR se;
    DSG4_SEND *slot=0;INT rr,error=0;
    if(!f)f=(P_WSASendTo)wsproc("WSASendTo");
    if(!ge)ge=(P_WSAGetLastError)wsproc("WSAGetLastError");
    if(!se)se=(DSG4_SET_ERROR)wsproc("WSASetLastError");
    if(!f || !ge || !se){if(se)se(10093);return SOCKET_ERROR;}
    if(ov && !cb && to && tolen==(INT)sizeof(SOCKADDR_IN) &&
       ((const SOCKADDR_IN*)to)->sin_family==AF_INET){
        slot=dsg4_claim(s,ov,(const SOCKADDR_IN*)to,&error);
        if(!slot){if(sent)*sent=0;dsg4_error(error);se(error);return SOCKET_ERROR;}
        to=&slot->address;
    }
    rr=f(s,bufs,cnt,sent,flags,to,tolen,ov,cb);
    if(rr==SOCKET_ERROR)error=ge();
    if(slot)dsg4_submitted(slot,rr,error);
    if(rr==SOCKET_ERROR){dsg4_error(error);se(error);}
    return rr;
}
/* Called only by the existing heartbeat; bounded logging, no per-packet I/O. */
static void dsg4_flush(void){
    DWORD held,peak,pending,errors,last;char n[16];
    if(g_dsg4_reports>=65)return;
    dsg4_lock();held=g_dsg4_held;peak=g_dsg4_peak;pending=g_dsg4_pending;
    errors=g_dsg4_errors;last=g_dsg4_last_error;dsg4_unlock();
    if(errors==g_dsg4_report_errors && (g_dsg4_report_pending || !pending))return;
    g_dsg4_reports++;g_dsg4_report_pending=pending;g_dsg4_report_errors=errors;
    append_text("DSG4 SEND held=");u32hex(n,held);append_text(n);
    append_text(" peak=");u32hex(n,peak);append_text(n);
    append_text(" pending=");u32hex(n,pending);append_text(n);
    append_text(" errors=");u32hex(n,errors);append_text(n);
    append_text(" last_error=");u32hex(n,last);append_line(n);
}
