/* DSR2: recover an ownerless direct endpoint using an exact per-player PRIME.
 * No global hint rearming. A PRIME alone never edits a route. Recovery also
 * requires a later direct receive on that map and the matching native XNADDR.
 * Existing mesh owners, relay routes and ambiguous endpoints are untouched.
 */
#define R2_MAX 32
#define R2_TTL 10000UL
typedef struct { DWORD used,tick,rx_tick,tag,ip,vip; WORD port,logical; BYTE sid[8]; } R2_NOTE;
static R2_NOTE g_r2_note[R2_MAX];
static volatile DWORD g_r2_lock;
static DWORD g_r2_logs;
static int dsr2_enabled(void){return g_dedicated_advert_active&&g_dedicated_locator_identity_valid&&pGetTickCount;}
static int dsr2_live(const R2_NOTE*n,DWORD now){return n->used&&(DWORD)(now-n->tick)<R2_TTL&&sr176_bytes_equal(n->sid,g_dedicated_locator_kid.ab,8);}
static int dsr2_direct(DWORD ip,WORD port){
 return ip&&ip!=0xffffffffUL&&ip!=physical_loopback_ip()&&!is_virtual_peer_ip(ip)&&port&&
        !peer_map_is_relay_endpoint(ip,port);
}
static int dsr2_orphan(const SR_PEER_MAP*m,DWORD ip,WORD port){
 DWORD i,n=0;
 if(!m||!m->active||m->kid_valid||!is_virtual_peer_ip(m->virt_ip)||
    m->real_ip!=ip||m->real_port!=port||m->route_ip!=ip||m->route_port!=port||!dsr2_direct(ip,port))return 0;
 for(i=0;i<SR_PEER_MAP_MAX;i++)if(g_peer_map[i].active&&
    (g_peer_map[i].virt_ip==m->virt_ip||
     (g_peer_map[i].real_ip==ip&&g_peer_map[i].real_port==port)||
     (g_peer_map[i].route_ip==ip&&g_peer_map[i].route_port==port)))n++;
 if(n!=1)return 0;
 for(i=0;i<SR176_MAX_PEERS;i++)if(g_sr176_peers[i].used&&g_sr176_peers[i].virt_ip==m->virt_ip)return 0;
 return 1;
}
static void dsr2_prime(const BYTE*p,DWORD cb,const SOCKADDR_IN*from);
static void dsr2_prime_pm2_body(const BYTE*p,DWORD cb,const SOCKADDR_IN*from){
 DWORD now,tag,i,slot=R2_MAX,logical;
 if(!dsr2_enabled()||!p||cb!=SRP_PACKET_BYTES||!from||from->sin_family!=AF_INET||
    rd32le(p)!=SRP_MAGIC||rd32le(p+4)!=SRP_VERSION||rd32le(p+8)!=SRP_OP_PRIME||
    rd32le(p+12)||!sr176_bytes_equal(p+20,g_dedicated_locator_kid.ab,8)||
    !dsr2_direct(from->sin_addr.s_addr,from->sin_port))return;
 tag=rd32le(p+28);logical=rd32le(p+16);
 if(!tag||tag==local_instance_tag()||!logical||logical>0xffffUL)return;
 now=pGetTickCount();if(__sync_lock_test_and_set(&g_r2_lock,1))return;
 for(i=0;i<R2_MAX;i++){
  R2_NOTE*n=&g_r2_note[i];
  if(dsr2_live(n,now)&&n->tag==tag&&n->ip==from->sin_addr.s_addr&&n->port==from->sin_port&&n->logical==(WORD)logical){slot=i;break;}
  if(!dsr2_live(n,now)&&slot==R2_MAX)slot=i;
 }
 if(slot<R2_MAX){
  R2_NOTE*n=&g_r2_note[slot];mem_zero(n,sizeof(*n));n->used=1;n->tick=now;n->tag=tag;
  n->ip=from->sin_addr.s_addr;n->port=from->sin_port;n->logical=(WORD)logical;sr176_copy(n->sid,p+20,8);
 }
 __sync_lock_release(&g_r2_lock);
}
static void dsr2_prime(const BYTE*p,DWORD cb,const SOCKADDR_IN*from){int held=pm2_scope_enter();dsr2_prime_pm2_body(p,cb,from);pm2_scope_leave(held);}

static void dsr2_rx(const SR_PEER_MAP*m,DWORD ip,WORD port);
static void dsr2_rx_pm2_body(const SR_PEER_MAP*m,DWORD ip,WORD port){
 /* DSR3 also records receives on owned direct maps. DSR2 recovery still
  * requires dsr2_orphan at the final mutation; ownership is never bypassed. */
 DWORD i,now;if(!dsr2_enabled()||!m||!m->active||!is_virtual_peer_ip(m->virt_ip)||
  m->real_ip!=ip||m->real_port!=port||m->route_ip!=ip||m->route_port!=port||!dsr2_direct(ip,port))return;
 now=pGetTickCount();if(__sync_lock_test_and_set(&g_r2_lock,1))return;
 for(i=0;i<R2_MAX;i++){
  R2_NOTE*n=&g_r2_note[i];if(dsr2_live(n,now)&&n->ip==ip&&n->port==port){n->vip=m->virt_ip;n->rx_tick=now;}
 }
 __sync_lock_release(&g_r2_lock);
}
static void dsr2_rx(const SR_PEER_MAP*m,DWORD ip,WORD port){int held=pm2_scope_enter();dsr2_rx_pm2_body(m,ip,port);pm2_scope_leave(held);}

static int dsr2_reuse(const XNADDR*x,const XNKID*id,IN_ADDR*out);
static int dsr2_reuse_pm2_body(const XNADDR*x,const XNKID*id,IN_ADDR*out){
 DWORD i,j,tag,now,count=0,chosen=R2_MAX,vip=0;SR_PEER_MAP*m;SR176_PEERID pid;
 if(!dsr2_enabled()||!x||!id||!out||x->inaOnline.s_addr!=physical_loopback_ip()||
    !sr176_bytes_equal(id->ab,g_dedicated_locator_kid.ab,8)||x->abEnet[0]!=2||x->abEnet[5]!=1)return 0;
 tag=rd32le(x->abEnet+1);if(!tag||tag==local_instance_tag())return 0;
 for(i=0;i<20;i++)if(x->abOnline[i]!=(BYTE)(0x80+i+(tag&31)))return 0;
 pid=sr176_peer_id(id->ab,x);if(sr176_peer_by_id(id->ab,pid))return 0;
 now=pGetTickCount();if(__sync_lock_test_and_set(&g_r2_lock,1))return 0;
 for(i=0;i<R2_MAX;i++){
  R2_NOTE*n=&g_r2_note[i];if(dsr2_live(n,now)&&n->tag==tag){count++;chosen=i;}
 }
 if(count==1){
  R2_NOTE*n=&g_r2_note[chosen];
  if(n->vip&&n->logical==x->wPortOnline&&(DWORD)(now-n->rx_tick)<R2_TTL){
   /* Two advertised identities on the same public endpoint are ambiguous. */
   for(j=0;j<R2_MAX;j++)if(j!=chosen&&dsr2_live(&g_r2_note[j],now)&&
      g_r2_note[j].ip==n->ip&&g_r2_note[j].port==n->port)break;
   m=peer_map_by_virtual(n->vip);
   if(j==R2_MAX&&dsr2_orphan(m,n->ip,n->port)){
    vip=n->vip;peer_map_set(vip,x->wPortOnline,n->ip,n->port);peer_map_tag_kid(vip,id);
    out->s_addr=vip;n->used=0;
    if(g_inbound_hint_virt_ip==vip)g_inbound_hint_armed=0;
   }
  }
 }
 __sync_lock_release(&g_r2_lock);
 if(vip&&g_r2_logs<128){
  char line[160],*p=line;g_r2_logs++;p=m109_cat(p,"DSR2 REUSED_DIRECT vip=");p=m109_hex(p,vip);
  p=m109_cat(p," player=");p=m109_hex(p,tag);*p=0;m109_atomic_line(line);
 }
 return vip!=0;
}
static int dsr2_reuse(const XNADDR*x,const XNKID*id,IN_ADDR*out){int held=pm2_scope_enter();int result=dsr2_reuse_pm2_body(x,id,out);pm2_scope_leave(held);return result;}

