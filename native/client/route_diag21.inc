/* CI21 passive route-change recorder. Packet paths only enqueue bounded
 * records; disk output is drained by Match Info after the native lock exits.
 * No route decisions, packet formats or sends are changed. */
typedef struct {
 DWORD tick,virt,oldip,newip,oldport,newport,logical,kidvalid;
 BYTE kid[8];const char *file;DWORD line;
} C21_ROUTE;
static C21_ROUTE g_c21_queue[64];
static volatile DWORD g_c21_lock,g_c21_head,g_c21_tail,g_c21_dropped;
static DWORD g_c21_lines,g_c21_reports,g_c21_tick;
static void c21_lock(void){while(__sync_lock_test_and_set(&g_c21_lock,1)){} }
static void c21_unlock(void){__sync_lock_release(&g_c21_lock);}
static void c21_route(const SR_PEER_MAP*m,DWORD oldip,WORD oldport,const char *file,DWORD line){
 DWORD i,now;C21_ROUTE*r;
 if((!SR_COMPACT_TRACE&&!g_remote_dedicated_active)||(oldip==m->route_ip&&oldport==m->route_port))return;
 now=pGetTickCount?pGetTickCount():0;
 if(SR_COMPACT_TRACE){if(__sync_lock_test_and_set(&g_c21_lock,1)){__sync_fetch_and_add(&g_c21_dropped,1);return;}}
 else c21_lock();
 if((DWORD)(g_c21_head-g_c21_tail)>=64){g_c21_dropped++;c21_unlock();return;}
 r=&g_c21_queue[g_c21_head%64];r->tick=now;r->virt=m->virt_ip;r->oldip=oldip;r->newip=m->route_ip;
 r->oldport=oldport;r->newport=m->route_port;r->logical=m->virt_port;r->kidvalid=m->kid_valid;
 for(i=0;i<8;i++)r->kid[i]=m->kid[i];r->file=file;r->line=line;g_c21_head++;c21_unlock();
}
