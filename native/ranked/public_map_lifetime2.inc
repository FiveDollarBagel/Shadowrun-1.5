/* Only the verified native network pump offers reclamation opportunities.
 * Native CS, both queue CS, drained rings and receive-buffer pins, all 72
 * conduit slots, and short route/host/rendezvous locks protect adoption.
 * Legacy DSR1 retirement retains its existing all-bank ownership policy. */
typedef BOOL (STDCALL *PM2_TRY_CS)(void*);
typedef void (STDCALL *PM2_LEAVE_CS)(void*);
static PM2_TRY_CS g_pm2_try_native;
static PM2_LEAVE_CS g_pm2_leave_native;
static int pm2_native_snapshot(DWORD *vips,DWORD *count){
 DWORD b,j,i,total=0;BYTE*q;
 if(!g_pm2_base||!vips||!count)return 0;
 for(j=0;j<4;j++){
  b=g_pm2_base+0xe8f1d8UL+j*0xab020UL;
  if(!guide72_range(b,0xab010UL,0))return 0;
  for(i=0;i<18;i++){
   q=(BYTE*)(ULONG_PTR)(b+0x10+i*0x9800UL);
   if(*(DWORD*)(q+0x4c)!=b)return 0;
   if(q[0x97f8])vips[total++]=*(DWORD*)(q+0x158);
  }
 }
 *count=total;return 1;
}
static int pm2_native_refs(DWORD vip,DWORD *refs){
 DWORD vips[72],count,i,total=0,hostip=dsr1_swap(vip);
 if(!refs||!pm2_native_snapshot(vips,&count))return 0;
 for(i=0;i<count;i++)if(vips[i]==hostip)total++;
 *refs=total;return 1;
}
static int pm2_queues_empty(void){
 DWORD transport=g_pm2_base+0xe7a040UL,offsets[2]={0xb8,0xa928},i;
 for(i=0;i<2;i++){
  DWORD q=transport+offsets[i],head,tail;
  if(!guide72_range(q+0x2564,8,0)||!guide72_range(q+0xa850,27,0))return -1;
  /* Auxiliary delayed delivery is outside the enumerated ring layout. */
  if(*(BYTE*)(ULONG_PTR)(q+0xa86a))return 0;
  head=*(DWORD*)(ULONG_PTR)(q+0x2564);tail=*(DWORD*)(ULONG_PTR)(q+0x2568);
  if(head>=128||tail>=128)return -1;if(head!=tail)return 0;
 }
 return 1;
}
static int pm2_endpoint(const SR_PEER_MAP*m,DWORD ip,WORD port){
 return (ip==m->virt_ip&&port==m->virt_port)||
        (ip==m->real_ip&&port==m->real_port)||
        (ip==m->route_ip&&port==m->route_port);
}
static int pm2_pending(const SR_PEER_MAP*m,DWORD now){
 DWORD i;
 if(g_inbound_hint_armed&&g_inbound_hint_virt_ip==m->virt_ip)return 1;
 if(g_auto_relay_candidate&&g_auto_relay_virt_ip==m->virt_ip)return 1;
 if(g_relay_peer_active&&g_relay_peer_virt_ip==m->virt_ip)return 1;
 for(i=0;i<SR176_MAX_PEERS;i++)if(g_sr176_peers[i].used&&g_sr176_peers[i].virt_ip==m->virt_ip)return 1;
 for(i=0;i<R2_MAX;i++){
  R2_NOTE*n=&g_r2_note[i];R3_PENDING*p=&g_r3_pending[i];
  if(dsr2_live(n,now)&&(n->vip==m->virt_ip||pm2_endpoint(m,n->ip,n->port)))return 1;
  if(dsr3_live(p,now)&&(p->oldvip==m->virt_ip||p->newvip==m->virt_ip||pm2_endpoint(m,p->ip,p->port)))return 1;
 }
 for(i=0;i<HOST_GRANTS;i++){
  HOST_GRANT*g=&g_host_grants[i];
  if(g->used&&!host_grant_expired(g,now)&&pm2_endpoint(m,g->ip,g->port))return 1;
 }
 return 0;
}
static void pm2_collect(void){
 DWORD now,last,i,j,native_vips[74],native_count=0;int queues,held=0,hostheld=0,r2held=0,qheld=0;void*cs;
 DWORD transport=g_pm2_base+0xe7a040UL,q[2]={transport+0xb8,transport+0xa928};
 __sync_fetch_and_add(&g_pm2.pump_calls,1);
 if(!g_pm2.enabled||!g_dedicated_advert_active||!pGetTickCount||!g_pm2_try_native||!g_pm2_leave_native)return;
 now=pGetTickCount();last=g_pm2_last_attempt;
 /* Bound failed attempts too: a busy native queue must not trigger full
    validation at the native pump frequency. last_sweep_tick stays semantic. */
 if((DWORD)(now-last)<1000UL||__sync_val_compare_and_swap(&g_pm2_last_attempt,last,now)!=last)return;
 cs=(void*)(ULONG_PTR)(g_pm2_base+0xe7a000UL);
 if(!g_pm2_try_native(cs)){__sync_fetch_and_add(&g_pm2.busy_skips,1);return;}
 /* Both queue constructors initialize +2770 unconditionally. The producer
    publishes its ring head under this lock after returning from our receive
    wrapper, independently of the global native CS. Hold both through clear. */
 for(i=0;i<2;i++){
  if(!guide72_range(q[i]+0x2770,24,0)){g_pm2.layout_skips++;goto done;}
  if(!g_pm2_try_native((void*)(ULONG_PTR)(q[i]+0x2770))){g_pm2.busy_skips++;goto done;}
  qheld++;
 }
 if(!(held=pm2_scope_try())){__sync_fetch_and_add(&g_pm2.busy_skips,1);goto done;}
 /* Existing host/rendezvous code may acquire route scope while it owns
    these locks. Nonblocking acquisition is mandatory in this reverse order. */
 if(__sync_lock_test_and_set(&g_host_lock,1)){g_pm2.busy_skips++;goto done;}hostheld=1;
 if(__sync_lock_test_and_set(&g_r2_lock,1)){g_pm2.busy_skips++;goto done;}r2held=1;
 queues=pm2_queues_empty();if(queues<0){g_pm2.layout_skips++;goto done;}if(!queues){g_pm2.queue_skips++;goto done;}
 /* A ranked reservation can exist before it owns a native conduit. Its
    endpoint is not reliable yet. Defer the entire sweep while any of the
    sixteen reservation slots has outstanding seats. */
 {
  DWORD owner=g_pm2_base+0x153e520UL;
  if(!guide72_range(owner,0x688UL,0)||*(DWORD*)(ULONG_PTR)owner!=g_pm2_base+0xb3b784UL){
   g_pm2.layout_skips++;goto done;
  }
  for(i=0;i<16;i++){
   if(*(DWORD*)(ULONG_PTR)(owner+0x8cUL+i*0x60UL)){g_pm2.protected_routes++;goto done;}
  }
 }
 if(!pm2_native_snapshot(native_vips,&native_count)){g_pm2.layout_skips++;goto done;}
 /* A receive may have returned its translated sockaddr before the producer
    publishes the ring entry. Retain both buffers even when stale/untyped.
    Native banks store host order; sockaddr stores the opposite byte order. */
 for(i=0;i<2;i++)native_vips[native_count++]=dsr1_swap(*(DWORD*)(ULONG_PTR)(q[i]+0xa854));
 g_pm2.last_sweep_tick=now;g_pm2.sweeps++;g_pm2.active_maps=0;
 for(i=0;i<SR_PEER_MAP_MAX;i++){
  SR_PEER_MAP*m=&g_peer_map[i];DWORD gen=g_pm2_lease[i].generation;
  if(!m->active)continue;g_pm2.active_maps++;
  if(!gen||!pm2_remote_virtual(m->virt_ip)||m->kid_valid||
     !m->real_ip||!m->real_port||m->real_ip!=m->route_ip||m->real_port!=m->route_port||
     peer_map_is_relay_endpoint(m->route_ip,m->route_port)||
     (DWORD)(now-g_pm2_lease[i].last_activity)<PM2_IDLE_MS||pm2_pending(m,now)){
   g_pm2.protected_routes++;continue;
  }
  for(j=0;j<native_count;j++)if(native_vips[j]==dsr1_swap(m->virt_ip))break;
  if(j<native_count){g_pm2.protected_routes++;continue;}
  /* Route scope excludes every transport mutation; generation is checked
     again to document and test the slot identity requirement. */
  if(gen!=g_pm2_lease[i].generation)continue;
  g_pm2.last_reclaimed_vip=m->virt_ip;pm2_clear_slot(i);g_pm2.reclaimed++;g_pm2.active_maps--;
 }
done:
 if(r2held)__sync_lock_release(&g_r2_lock);
 if(hostheld)__sync_lock_release(&g_host_lock);
 pm2_scope_leave(held);
 while(qheld)g_pm2_leave_native((void*)(ULONG_PTR)(q[--qheld]+0x2770));
 g_pm2_leave_native(cs);
}
__declspec(naked) static void pm2_pump_wrap(void){__asm{
 pushfd
 pushad
 mov ebp,esp
 sub esp,220h
 and esp,0FFFFFFF0h
 fxsave [esp]
 sub esp,10h
 call pm2_collect
 add esp,10h
 fxrstor [esp]
 mov esp,ebp
 popad
 popfd
 pop edi
 pop esi
 pop ebx
 ret
}}
static int pm2_signatures(DWORD b){
 static const BYTE ep[]={0x5f,0x5e,0x5b,0xc3,0xcc};
 static const BYTE loop[]={0x8d,0xb3,0x98,0x51,0x01,0x00,0x8d,0x49,0x00,0x83,0xff,0x04,0x73,0x1b,0x80,0xbe,0x10,0xb0,0x0a,0x00,0x00,0x74,0x07,0x8b,0xce,0xe8,0x3b,0x4b,0x03,0x00,0x83,0xc7,0x01,0x81,0xc6,0x20,0xb0,0x0a,0x00,0xeb,0xe0};
 static const BYTE queue[]={0x8b,0x8e,0x64,0x25,0x00,0x00,0x32,0xc0,0x3b,0x8e,0x68,0x25,0x00,0x00};
 static const BYTE recv_addr[]={0x8d,0x83,0x60,0xa8,0x00,0x00,0x50,0xc7,0x00,0x10,0x00,0x00,0x00,0x89,0x4c,0x24,0x78,0x8d,0x83,0x50,0xa8,0x00,0x00};
 static const BYTE recv_read[]={0x8b,0x87,0x54,0xa8,0x00,0x00,0x50,0xe8,0xc0,0x62,0x55,0x00,0x0f,0xb7,0x8f,0x52,0xa8,0x00,0x00};
 static const BYTE recv_aux[]={0x80,0xbf,0x6a,0xa8,0x00,0x00,0x00,0x0f,0x84,0xa5,0x00,0x00,0x00,0x56,0x8d,0x8f,0xb8,0x67,0x00,0x00,0xe8,0xc9,0xee,0xff,0xff};
 static const BYTE q_lock[]={0x8d,0x9f,0x70,0x27,0x00,0x00,0x53};
 static const BYTE q_publish[]={0x8b,0x87,0x64,0x25,0x00,0x00,0x89,0xb4,0x87,0x70,0x25,0x00,0x00,0x8b,0x8f,0x64,0x25,0x00,0x00,0x83,0xc1,0x01,0x83,0xe1,0x7f,0x53,0x89,0x8f,0x64,0x25,0x00,0x00};
 static const BYTE q_init[]={0x8d,0x86,0x70,0x27,0x00,0x00,0x50,0xff,0xd7};
 BYTE cs[]={0xb9,0,0,0,0,0xe9,0xc6,0x71,0x02,0x00};
 BYTE enter[]={0xff,0x15,0,0,0,0},leave[]={0xff,0x15,0,0,0,0},init[]={0x8b,0x3d,0,0,0,0};
 *(DWORD*)(cs+1)=b+0xe7a000UL;
 *(DWORD*)(enter+2)=b+0x158b27cUL;*(DWORD*)(leave+2)=b+0x158b278UL;*(DWORD*)(init+2)=b+0x158b120UL;
 return b&&dsr1_bytes(b+0x232777,ep,sizeof(ep))&&dsr1_bytes(b+0x232727,loop,sizeof(loop))&&
        dsr1_bytes(b+0x2639a6,queue,sizeof(queue))&&dsr1_bytes(b+0x231550,cs,sizeof(cs))&&
        dsr1_bytes(b+0x265ad3,recv_addr,sizeof(recv_addr))&&
        dsr1_bytes(b+0x265168,recv_read,sizeof(recv_read))&&
        dsr1_bytes(b+0x26521e,recv_aux,sizeof(recv_aux))&&
        dsr1_bytes(b+0x2653a5,q_lock,sizeof(q_lock))&&
        dsr1_bytes(b+0x2653b2,q_publish,sizeof(q_publish))&&
        dsr1_bytes(b+0x26492c,q_init,sizeof(q_init))&&
        dsr1_bytes(b+0x2653ac,enter,sizeof(enter))&&dsr1_bytes(b+0x2653d2,leave,sizeof(leave))&&
        dsr1_bytes(b+0x2648f4,init,sizeof(init));
}
static void pm2_install(void){
 DWORD b;BYTE patch[5];HMODULE k;
 if(g_pm2.attempted||!g_dedicated_advert_active)return;g_pm2.attempted=1;
 if(!pGetProcAddress||!pGetCurrentThreadId||!pGetTickCount)init_kernel();
 k=find_module("kernel32.dll");
 if(k&&pGetProcAddress){g_pm2_try_native=(PM2_TRY_CS)pGetProcAddress(k,"TryEnterCriticalSection");g_pm2_leave_native=(PM2_LEAVE_CS)pGetProcAddress(k,"LeaveCriticalSection");}
 b=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");
 if(!pGetCurrentThreadId||!pGetTickCount||!g_pm2_try_native||!g_pm2_leave_native||!pm2_signatures(b)){
  m109_atomic_line("PM2 NOT_INSTALLED native layout/API mismatch");return;
 }
 g_pm2_base=b;g_pm2.base=b;
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)pm2_pump_wrap-(b+0x23277cUL);
 if(!guide72_patch(b+0x232777,patch,sizeof(patch))){m109_atomic_line("PM2 NOT_INSTALLED protection failed");return;}
 g_pm2.enabled=1;m109_atomic_line("PM2 READY native pump direct-orphan cleanup; neutralized direct packets do not learn routes");
}
