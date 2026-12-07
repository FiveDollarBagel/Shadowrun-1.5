/* DSD2 observational recorder. No sends, map edits, slot edits, or hint writes.
 * Packet callbacks enqueue fixed records using a try-lock; never wait or write
 * to disk. Only the existing one-second heartbeat worker drains the queue.
 * Snapshots of game-owned tables are observational, not synchronized proofs
 * of ownership. seq is enqueue order; tick is callback observation time.
 */
enum { D2_EVENT,D2_TICK,D2_SEQ,D2_SITE,D2_INPUT,D2_PORT,D2_VIP,D2_OLDIP,
 D2_OLDPORT,D2_MAP,D2_REAL,D2_REALPORT,D2_ROUTE,D2_ROUTEPORT,D2_LOGICAL,
 D2_KID,D2_SID0,D2_SID1,D2_HOST0,D2_HOST1,D2_HINT,D2_HINTVIP,D2_HINTPORT,
 D2_PEERHI,D2_PEERLO,D2_PEER,D2_RELAY,D2_OWNERS,D2_MAPS,D2_PEERS,
 D2_AUX0,D2_AUX1,D2_FIELDS };
typedef struct { DWORD v[D2_FIELDS]; } D2_RECORD;
#define D2_CAPACITY 128
#define D2_LIMIT 4096
static D2_RECORD g_d2_queue[D2_CAPACITY];
static volatile DWORD g_d2_lock,g_d2_head,g_d2_tail,g_d2_dropped,g_d2_count;
static DWORD g_d2_rx_tick[SR_PEER_MAP_MAX],g_d2_rx_vip[SR_PEER_MAP_MAX];
static DWORD g_d2_full_tick,g_d2_full_seen,g_d2_summary_count,g_d2_summary_drop,g_d2_limit_logged;
static int dsd2_enabled(void){return g_dedicated_advert_active&&g_d2_count<D2_LIMIT;}
static void dsd2_snapshot(D2_RECORD*r,DWORD event,DWORD vip,const BYTE*sid,SR176_PEER*p);
static void dsd2_snapshot_pm2_body(D2_RECORD*r,DWORD event,DWORD vip,const BYTE*sid,SR176_PEER*p){
 DWORD i;SR_PEER_MAP*m=vip?peer_map_by_virtual(vip):0;
 mem_zero(r,sizeof(*r));r->v[D2_EVENT]=event;r->v[D2_VIP]=vip;
 r->v[D2_TICK]=pGetTickCount?pGetTickCount():0;
 r->v[D2_HINT]=g_inbound_hint_armed;r->v[D2_HINTVIP]=g_inbound_hint_virt_ip;r->v[D2_HINTPORT]=g_inbound_hint_port;
 if(g_dedicated_locator_identity_valid){r->v[D2_HOST0]=rd32le(g_dedicated_locator_kid.ab);r->v[D2_HOST1]=rd32le(g_dedicated_locator_kid.ab+4);}
 if(m){r->v[D2_MAP]=1;r->v[D2_REAL]=m->real_ip;r->v[D2_REALPORT]=m->real_port;
  r->v[D2_ROUTE]=m->route_ip;r->v[D2_ROUTEPORT]=m->route_port;r->v[D2_LOGICAL]=m->virt_port;
  r->v[D2_KID]=m->kid_valid;if(!sid&&m->kid_valid)sid=m->kid;}
 if(sid){r->v[D2_SID0]=rd32le(sid);r->v[D2_SID1]=rd32le(sid+4);}
 for(i=0;i<SR_PEER_MAP_MAX;i++)if(g_peer_map[i].active)r->v[D2_MAPS]++;
 for(i=0;i<SR176_MAX_PEERS;i++)if(g_sr176_peers[i].used){
  r->v[D2_PEERS]++;if(vip&&g_sr176_peers[i].virt_ip==vip)r->v[D2_OWNERS]++;
 }
 if(p){r->v[D2_PEER]=1;r->v[D2_PEERHI]=p->peer.hi;r->v[D2_PEERLO]=p->peer.lo;r->v[D2_RELAY]=p->relay_active;}
}
static void dsd2_snapshot(D2_RECORD*r,DWORD event,DWORD vip,const BYTE*sid,SR176_PEER*p){int held=pm2_scope_enter();dsd2_snapshot_pm2_body(r,event,vip,sid,p);pm2_scope_leave(held);}

static void dsd2_enqueue(D2_RECORD*r){
 if(__sync_lock_test_and_set(&g_d2_lock,1)){__sync_fetch_and_add(&g_d2_dropped,1);return;}
 if(g_d2_count<D2_LIMIT){
  if((DWORD)(g_d2_head-g_d2_tail)>=D2_CAPACITY)__sync_fetch_and_add(&g_d2_dropped,1);
  else {r->v[D2_SEQ]=++g_d2_count;g_d2_queue[g_d2_head%D2_CAPACITY]=*r;g_d2_head++;}
 }
 __sync_lock_release(&g_d2_lock);
}
static void dsd2_map(const SR_PEER_MAP*m,DWORD oldip,WORD oldport,DWORD site){
 D2_RECORD r;if(!dsd2_enabled()||(oldip==m->route_ip&&oldport==m->route_port))return;
 dsd2_snapshot(&r,1,m->virt_ip,0,0);r.v[D2_OLDIP]=oldip;r.v[D2_OLDPORT]=oldport;r.v[D2_SITE]=site;dsd2_enqueue(&r);
}
static void dsd2_full(DWORD vip,WORD port,DWORD ip,WORD realport,DWORD site){
 D2_RECORD r;DWORD now;if(!dsd2_enabled())return;now=pGetTickCount?pGetTickCount():0;
 if(g_d2_full_seen&&(DWORD)(now-g_d2_full_tick)<5000)return;g_d2_full_seen=1;g_d2_full_tick=now;
 dsd2_snapshot(&r,7,vip,0,0);r.v[D2_INPUT]=ip;r.v[D2_PORT]=realport;r.v[D2_LOGICAL]=port;r.v[D2_SITE]=site;dsd2_enqueue(&r);
}
static void dsd2_rx(const SR_PEER_MAP*m,DWORD ip,WORD port){
 DWORD i,now;D2_RECORD r;if(!dsd2_enabled())return;
 i=(DWORD)(m-g_peer_map);if(i>=SR_PEER_MAP_MAX)return;now=pGetTickCount?pGetTickCount():0;
 /* At most one snapshot per map slot per five seconds, or a changed VIP.
    This also exposes an old direct map that no longer has a mesh owner. */
 if(g_d2_rx_vip[i]==m->virt_ip&&(DWORD)(now-g_d2_rx_tick[i])<5000)return;
 g_d2_rx_tick[i]=now;g_d2_rx_vip[i]=m->virt_ip;
 dsd2_snapshot(&r,2,m->virt_ip,0,0);r.v[D2_INPUT]=ip;r.v[D2_PORT]=port;dsd2_enqueue(&r);
}
static void dsd2_xna(const XNADDR*a,const XNKID*id,const IN_ADDR*out,DWORD event){
 D2_RECORD r;SR176_PEERID pid;SR176_PEER*p=0;DWORD vip;
 if(!dsd2_enabled()||!a)return;
 if(id){pid=sr176_peer_id(id->ab,a);p=sr176_peer_by_id(id->ab,pid);}
 vip=out?out->s_addr:(p?p->virt_ip:(g_inbound_hint_armed?g_inbound_hint_virt_ip:0));
 dsd2_snapshot(&r,event,vip,id?id->ab:0,p);r.v[D2_INPUT]=a->inaOnline.s_addr;r.v[D2_PORT]=a->wPortOnline;
 if(id){r.v[D2_PEERHI]=pid.hi;r.v[D2_PEERLO]=pid.lo;}dsd2_enqueue(&r);
}
static void dsd2_frame(const BYTE*h);
static void dsd2_frame_pm2_body(const BYTE*h){
 SR176_PEERID src,dst,self;SR176_PEER*p;SR_PEER_MAP*m;XNADDR local;D2_RECORD r;DWORD flags=0;
 if(!dsd2_enabled())return;src=sr176_rd_peer(h+16);p=sr176_peer_by_id(h+8,src);
 m=p?peer_map_by_virtual(p->virt_ip):0;
 /* Ordinary established relay packets require only these two lookups. */
 if(p&&m&&m->route_ip==g_srd_cfg.ip&&m->route_port==g_srd_cfg.port_net)return;
 dst=sr176_rd_peer(h+24);sr176_local_xna(&local);self=sr176_peer_id(h+8,&local);
 if(sr176_peerid_equal(dst,self))flags|=1;
 if(g_dedicated_locator_identity_valid&&sr176_bytes_equal(h+8,g_dedicated_locator_kid.ab,8))flags|=2;
 dsd2_snapshot(&r,5,p?p->virt_ip:sr176_synth_virt(src),h+8,p);
 r.v[D2_PEERHI]=src.hi;r.v[D2_PEERLO]=src.lo;r.v[D2_INPUT]=dst.hi;r.v[D2_PORT]=dst.lo;
 r.v[D2_AUX0]=flags;r.v[D2_AUX1]=sr176_rd16be(h+40);dsd2_enqueue(&r);
}
static void dsd2_frame(const BYTE*h){int held=pm2_scope_enter();dsd2_frame_pm2_body(h);pm2_scope_leave(held);}

static void dsd2_retire(DWORD slot,DWORD vip,DWORD why,DWORD refs,DWORD maps,DWORD peers){
 D2_RECORD r;if(!dsd2_enabled())return;dsd2_snapshot(&r,6,vip,0,0);
 r.v[D2_INPUT]=slot;r.v[D2_PORT]=why;r.v[D2_AUX0]=refs;r.v[D2_AUX1]=(maps&0xffffUL)|(peers<<16);dsd2_enqueue(&r);
}
/* The line is <850 bytes with all 32 fields, below m109_atomic_line's cap.
 * No disk operation occurs while holding the queue lock. */
static void dsd2_flush(void){
 static const char*names[D2_FIELDS]={" ev="," tick="," seq="," site="," in="," port="," vip="," old=",
 " oldport="," map="," real="," realport="," route="," routeport="," logical=",
 " kid="," sid0="," sid1="," host0="," host1="," hint="," hintvip="," hintport=",
 " peerhi="," peerlo="," peer="," relay="," owners="," maps="," peers="," aux0="," aux1="};
 DWORD n,i,count,drops;D2_RECORD r;char line[850],*p;
 for(n=0;n<16;n++){
  if(__sync_lock_test_and_set(&g_d2_lock,1))return;
  if(g_d2_tail==g_d2_head){__sync_lock_release(&g_d2_lock);break;}
  r=g_d2_queue[g_d2_tail%D2_CAPACITY];g_d2_tail++;__sync_lock_release(&g_d2_lock);
  p=m109_cat(line,"DSD2");for(i=0;i<D2_FIELDS;i++){p=m109_cat(p,names[i]);p=m109_hex(p,r.v[i]);}*p=0;m109_atomic_line(line);
 }
 count=g_d2_count;drops=g_d2_dropped;
 if(count!=g_d2_summary_count||drops!=g_d2_summary_drop){
  g_d2_summary_count=count;g_d2_summary_drop=drops;p=m109_cat(line,"DSD2 QUEUE accepted=");p=m109_hex(p,count);
  p=m109_cat(p," dropped=");p=m109_hex(p,drops);p=m109_cat(p," pending=");p=m109_hex(p,g_d2_head-g_d2_tail);*p=0;m109_atomic_line(line);
 }
 if(count>=D2_LIMIT&&!g_d2_limit_logged){g_d2_limit_logged=1;m109_atomic_line("DSD2 LIMIT reached: further observations disabled; routing unchanged");}
}
