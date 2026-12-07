/* DSR3: wait for native retirement before transferring an observed endpoint.
 * Preserve the new player's VIP. No native writes, timers or forced route lease.
 * PRIME is existing rendezvous metadata, not player authentication.
 */
typedef struct {
 DWORD used,tick,tag,oldvip,newvip,ip; WORD port,logical;
 BYTE sid[8]; SR176_PEERID oldpeer,newpeer;
} R3_PENDING;
static R3_PENDING g_r3_pending[R2_MAX];
static DWORD g_r3_logs;
static int dsr3_live(const R3_PENDING*p,DWORD now){
 return p->used==1&&(DWORD)(now-p->tick)<R2_TTL&&sr176_bytes_equal(p->sid,g_dedicated_locator_kid.ab,8);
}
static void dsr3_log(const char*what,DWORD oldvip,DWORD newvip,DWORD tag){
 char line[192],*p=line;if(g_r3_logs>=128)return;g_r3_logs++;
 p=m109_cat(p,what);p=m109_cat(p," old=");p=m109_hex(p,oldvip);
 p=m109_cat(p," new=");p=m109_hex(p,newvip);p=m109_cat(p," player=");p=m109_hex(p,tag);
 *p=0;m109_atomic_line(line);
}
/* An endpoint and a virtual address must each have exactly one map. */
static int dsr3_unique_map(const SR_PEER_MAP*m,DWORD ip,WORD port){
 DWORD i,n=0;if(!m||!m->active)return 0;
 for(i=0;i<SR_PEER_MAP_MAX;i++)if(g_peer_map[i].active&&
  (g_peer_map[i].virt_ip==m->virt_ip||(g_peer_map[i].real_ip==ip&&g_peer_map[i].real_port==port)||
   (g_peer_map[i].route_ip==ip&&g_peer_map[i].route_port==port)))n++;
 return n==1;
}
static SR176_PEER*dsr3_owner(DWORD vip){
 DWORD i,n=0;SR176_PEER*owner=0;XNADDR local;SR176_PEERID self;
 sr176_local_xna(&local);self=sr176_peer_id(g_dedicated_locator_kid.ab,&local);
 for(i=0;i<SR176_MAX_PEERS;i++)if(g_sr176_peers[i].used&&g_sr176_peers[i].virt_ip==vip){owner=&g_sr176_peers[i];n++;}
 if(n!=1||!sr176_bytes_equal(owner->sid,g_dedicated_locator_kid.ab,8)||sr176_peerid_equal(owner->peer,self))return 0;
 return owner;
}
static SR176_PEER*dsr3_target(DWORD vip,SR176_PEERID pid,WORD logical){
 SR_PEER_MAP*m=peer_map_by_virtual(vip);SR176_PEER*p=dsr3_owner(vip);DWORD i,n=0;
 if(!is_virtual_peer_ip(vip)||!p||!sr176_peerid_equal(p->peer,pid)||p->logical_port!=logical||
    !m||!peer_kid_equal(m,&g_dedicated_locator_kid)||m->virt_port!=logical||m->real_ip||m->real_port||
    !peer_map_is_relay_endpoint(m->route_ip,m->route_port))return 0;
 for(i=0;i<SR_PEER_MAP_MAX;i++)if(g_peer_map[i].active&&g_peer_map[i].virt_ip==vip)n++;
 return n==1?p:0;
}
static void dsr3_xna(const XNADDR*x,const XNKID*id,const IN_ADDR*out);
static void dsr3_xna_pm2_body(const XNADDR*x,const XNKID*id,const IN_ADDR*out){
 DWORD now,tag,i,j,chosen=R2_MAX,count=0,slot=R2_MAX;SR176_PEERID pid;SR176_PEER*old;SR_PEER_MAP*m;R2_NOTE*n;R3_PENDING*p;
 if(!dsr2_enabled()||!g_dsr1_installed||!x||!id||!out||x->inaOnline.s_addr!=physical_loopback_ip()||
    !sr176_bytes_equal(id->ab,g_dedicated_locator_kid.ab,8)||x->abEnet[0]!=2||x->abEnet[5]!=1)return;
 tag=rd32le(x->abEnet+1);if(!tag||tag==local_instance_tag())return;
 for(i=0;i<20;i++)if(x->abOnline[i]!=(BYTE)(0x80+i+(tag&31)))return;
 pid=sr176_peer_id(id->ab,x);if(!dsr3_target(out->s_addr,pid,x->wPortOnline))return;
 now=pGetTickCount();if(__sync_lock_test_and_set(&g_r2_lock,1))return;
 for(i=0;i<R2_MAX;i++)if(dsr2_live(&g_r2_note[i],now)&&g_r2_note[i].tag==tag){chosen=i;count++;}
 if(count!=1)goto done;n=&g_r2_note[chosen];
 if(!n->vip||n->vip==out->s_addr||n->logical!=x->wPortOnline||(DWORD)(now-n->rx_tick)>=R2_TTL)goto done;
 for(j=0;j<R2_MAX;j++)if(j!=chosen&&dsr2_live(&g_r2_note[j],now)&&g_r2_note[j].ip==n->ip&&g_r2_note[j].port==n->port)goto done;
 m=peer_map_by_virtual(n->vip);old=dsr3_owner(n->vip);
 if(!old||sr176_peerid_equal(old->peer,pid)||!m||!peer_kid_equal(m,id)||
    m->real_ip!=n->ip||m->real_port!=n->port||m->route_ip!=n->ip||m->route_port!=n->port||
    !dsr2_direct(n->ip,n->port)||!dsr3_unique_map(m,n->ip,n->port))goto done;
 for(i=0;i<R2_MAX;i++){
  if(dsr3_live(&g_r3_pending[i],now)&&sr176_peerid_equal(g_r3_pending[i].newpeer,pid)){slot=i;break;}
  if(!dsr3_live(&g_r3_pending[i],now)&&slot==R2_MAX)slot=i;
 }
 if(slot==R2_MAX)goto done;
 p=&g_r3_pending[slot];mem_zero(p,sizeof(*p));p->used=1;p->tick=n->tick;p->tag=tag;
 p->oldvip=n->vip;p->newvip=out->s_addr;p->ip=n->ip;p->port=n->port;p->logical=n->logical;
 sr176_copy(p->sid,n->sid,8);p->oldpeer=old->peer;p->newpeer=pid;
 dsr3_log("DSR3 WAIT_RETIRE",p->oldvip,p->newvip,p->tag);
done:__sync_lock_release(&g_r2_lock);
}
static void dsr3_xna(const XNADDR*x,const XNKID*id,const IN_ADDR*out){int held=pm2_scope_enter();dsr3_xna_pm2_body(x,id,out);pm2_scope_leave(held);}

static void dsr3_retired(DWORD bank,DWORD oldvip,DWORD ip,DWORD port,DWORD hi,DWORD lo);
static void dsr3_retired_pm2_body(DWORD bank,DWORD oldvip,DWORD ip,DWORD port,DWORD hi,DWORD lo){
 DWORD now,i,chosen=R2_MAX,count=0,notes=0,ni=R2_MAX,refs=0;R3_PENDING*p;R2_NOTE*n;SR176_PEER*target;SR176_PEERID oldpid;
 if(!dsr2_enabled()||!g_dsr1_installed||!dsr2_direct(ip,(WORD)port))return;
 now=pGetTickCount();if(__sync_lock_test_and_set(&g_r2_lock,1))return;
 oldpid.hi=hi;oldpid.lo=lo;
 for(i=0;i<R2_MAX;i++)if(dsr3_live(&g_r3_pending[i],now)&&g_r3_pending[i].oldvip==oldvip){chosen=i;count++;}
 if(count!=1)goto done;p=&g_r3_pending[chosen];
 /* Consume once, including rejection. Never retry a different generation. */
 p->used=0;
 if(p->ip!=ip||p->port!=(WORD)port||!sr176_peerid_equal(p->oldpeer,oldpid))goto done;
 for(i=0;i<R2_MAX;i++)if(dsr2_live(&g_r2_note[i],now)&&
   (g_r2_note[i].tag==p->tag||(g_r2_note[i].ip==ip&&g_r2_note[i].port==(WORD)port))){notes++;ni=i;}
 if(notes!=1)goto done;n=&g_r2_note[ni];
 if(n->tag!=p->tag||n->tick!=p->tick||n->vip!=oldvip||n->ip!=ip||n->port!=(WORD)port||
    n->logical!=p->logical||(DWORD)(now-n->rx_tick)>=R2_TTL)goto done;
 target=dsr3_target(p->newvip,p->newpeer,p->logical);if(!target)goto done;
 /* Native cleanup must have removed the old owner, with no other endpoint
    claimant. Never change an active old slot or another player's route. */
 for(i=0;i<SR176_MAX_PEERS;i++)if(g_sr176_peers[i].used&&g_sr176_peers[i].virt_ip==oldvip)goto done;
 for(i=0;i<SR_PEER_MAP_MAX;i++)if(g_peer_map[i].active&&
   (g_peer_map[i].virt_ip==oldvip||(g_peer_map[i].real_ip==ip&&g_peer_map[i].real_port==(WORD)port)||
    (g_peer_map[i].route_ip==ip&&g_peer_map[i].route_port==(WORD)port)))goto done;
 if(!bank||bank>0xfff54fefUL||!guide72_range(bank,0xab010,0))goto done;
 for(i=0;i<18;i++){
  BYTE*q=(BYTE*)(ULONG_PTR)(bank+0x10+i*0x9800UL);
  if(*(DWORD*)(q+0x4c)!=bank)goto done;
  if(!q[0x97f8])continue;
  if(*(DWORD*)(q+0x158)==dsr1_swap(oldvip))goto done;
  if(*(DWORD*)(q+0x158)==dsr1_swap(p->newvip)){
   if(*(DWORD*)(q+0x15c))goto done;refs++;
  }
 }
 if(refs!=1)goto done;
 peer_map_set(p->newvip,p->logical,ip,(WORD)port);target->relay_active=0;n->used=0;
 dsr3_log("DSR3 HANDOFF_DIRECT",oldvip,p->newvip,p->tag);
done:__sync_lock_release(&g_r2_lock);
}
static void dsr3_retired(DWORD bank,DWORD oldvip,DWORD ip,DWORD port,DWORD hi,DWORD lo){int held=pm2_scope_enter();dsr3_retired_pm2_body(bank,oldvip,ip,port,hi,lo);pm2_scope_leave(held);}

/* Preserve the already-established identity and logical port when direct data
 * returns after a relay packet. No route is preferred without a real receive.
 * This also prevents a NAT public port becoming the game's logical port.
 */
static int dsr3_direct_inbound(SOCKADDR_IN*sa);
static int dsr3_direct_inbound_pm2_body(SOCKADDR_IN*sa){
 SR_PEER_MAP*m;SR176_PEER*p;DWORD ip;WORD port;
 if(!dsr2_enabled()||!g_dsr1_installed||!sa||sa->sin_family!=AF_INET)return 0;
 ip=sa->sin_addr.s_addr;port=sa->sin_port;if(!dsr2_direct(ip,port))return 0;
 m=peer_map_by_real(ip,port);
 if(!m||!peer_kid_equal(m,&g_dedicated_locator_kid)||!dsr3_unique_map(m,ip,port)||
    !peer_map_is_relay_endpoint(m->route_ip,m->route_port))return 0;
 p=dsr3_owner(m->virt_ip);if(!p||p->logical_port!=m->virt_port)return 0;
 peer_map_set(m->virt_ip,m->virt_port,ip,port);p->relay_active=0;
 dsd2_rx(m,ip,port);sa->sin_addr.s_addr=m->virt_ip;sa->sin_port=m->virt_port;
 return 1;
}
static int dsr3_direct_inbound(SOCKADDR_IN*sa){int held=pm2_scope_enter();int result=dsr3_direct_inbound_pm2_body(sa);pm2_scope_leave(held);return result;}

