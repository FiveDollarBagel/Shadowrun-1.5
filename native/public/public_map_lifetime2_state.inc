/* PM2: bounded public routing lifetime. No background reclamation. */
#define PM2_IDLE_MS 120000UL
typedef struct { DWORD generation,last_activity; } PM2_LEASE;
typedef struct {
 DWORD magic,version,size,enabled,attempted,base;
 DWORD pump_calls,sweeps,reclaimed,protected_routes,layout_skips,busy_skips,queue_skips;
 DWORD allocation_failures,outbound_missing,resolve_missing,neutralized_skips;
 DWORD last_sweep_tick,last_reclaimed_vip,active_maps,scope_failures;
} PM2_DIAGNOSTIC;
static volatile PM2_DIAGNOSTIC g_pm2={0x324D5053UL,2,sizeof(PM2_DIAGNOSTIC)};
static PM2_LEASE g_pm2_lease[SR_PEER_MAP_MAX];
static volatile DWORD g_pm2_owner;
static DWORD g_pm2_depth;
static DWORD g_pm2_base;
static volatile DWORD g_pm2_last_attempt;
static int pm2_scope_enter(void){
 DWORD tid;if(!pGetCurrentThreadId)init_kernel();
 if(!pGetCurrentThreadId){if(g_pm2.enabled)__sync_fetch_and_add(&g_pm2.scope_failures,1);return 0;}
 tid=pGetCurrentThreadId();if(!tid)return 0;
 if(g_pm2_owner==tid){g_pm2_depth++;return 1;}
 while(__sync_val_compare_and_swap(&g_pm2_owner,0,tid)!=0){__asm{pause}}
 g_pm2_depth=1;return 1;
}
static int pm2_scope_try(void){
 DWORD tid;if(!pGetCurrentThreadId||(tid=pGetCurrentThreadId())==0)return 0;
 /* Collector may never recycle inside a nested route operation. */
 if(__sync_val_compare_and_swap(&g_pm2_owner,0,tid)!=0)return 0;
 g_pm2_depth=1;return 1;
}
static void pm2_scope_leave(int held){
 if(!held)return;if(--g_pm2_depth==0)__sync_lock_release(&g_pm2_owner);
}
static void pm2_touch(const SR_PEER_MAP*m){
 DWORD i;if(!m||!pGetTickCount)return;i=(DWORD)(m-g_peer_map);
 if(i<SR_PEER_MAP_MAX&&m->active)g_pm2_lease[i].last_activity=pGetTickCount();
}
static void pm2_new_slot(DWORD i){
 DWORD gen=g_pm2_lease[i].generation+1;if(!gen)gen=1;
 g_pm2_lease[i].generation=gen;g_pm2_lease[i].last_activity=pGetTickCount?pGetTickCount():0;
}
static void pm2_clear_slot(DWORD i){
 pm2_new_slot(i);mem_zero(&g_peer_map[i],sizeof(g_peer_map[i]));
}
static int pm2_remote_virtual(DWORD ip){return (ip&0xffffUL)==0x4e7fUL;}
static INT pm2_socket_error(INT error){
 typedef void (STDCALL *PM2_SET_ERROR)(INT);PM2_SET_ERROR f=(PM2_SET_ERROR)wsproc("WSASetLastError");
 if(f)f(error);return SOCKET_ERROR;
}
static void pm2_install(void);
static void pm2_collect(void);
static int pm2_native_refs(DWORD vip,DWORD *refs);
