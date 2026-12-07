/* CI13: post-join LAN candidate exchange over the established chat channel.
 * Keep base peer maps untouched. Only a fresh challenge reply enables an
 * outbound override; validated probes enable inbound identity translation.
 * Offers are limited to RFC1918 addresses sharing the local /24 prefix.
 * This is deliberately conservative; other networks retain their old route.
 */
#define LN_OFFER 20
#define LN_PROBE 21
#define LN_REPLY 22
#define LN_BYTES 104
#define LN_LEASE 3500UL
typedef struct {DWORD ip,offer,probe,armed,ready,rx,tx,rxvalid,txvalid,logs;WORD port;BYTE token[16],remote[16],challenge[16];} LN_PEER;
typedef struct {DWORD used,virt,ip,rx,tx,rxvalid,txvalid;WORD logical,port;} LN_BIND;
static LN_PEER g_ln[16];static LN_BIND g_ln_bind[16];
static DWORD g_ln_local,g_ln_local_tick,g_ln_checked,g_ln_serial,g_ln_seen;
static void cn_lan_invalidate(void){cn_lock();mem_zero(g_ln_bind,sizeof(g_ln_bind));g_ln_serial++;cn_unlock();}
static int ln_private(DWORD ip){DWORD a=ip&255,b=(ip>>8)&255;return a==10||(a==172&&b>=16&&b<=31)||(a==192&&b==168);}
static int ln_candidate(DWORD ip){return ln_private(ip)&&ln_private(g_ln_local)&&ip!=g_ln_local&&(ip&0x00ffffffUL)==(g_ln_local&0x00ffffffUL)&&(ip>>24)!=0&&(ip>>24)!=255;}
static int ln_nonzero(const BYTE*p){DWORD i,v=0;for(i=0;i<16;i++)v|=p[i];return v!=0;}
static void ln_reset(DWORD i){mem_zero(&g_ln[i],sizeof(g_ln[i]));cn_lock();mem_zero(&g_ln_bind[i],sizeof(g_ln_bind[i]));cn_unlock();}
static void ln_clear(void){DWORD i;for(i=0;i<16;i++)ln_reset(i);g_ln_checked=g_ln_local=0;}
static void ln_publish(DWORD i){
 LN_BIND b;LN_PEER*l=&g_ln[i];SR176_PEER p;SOCKADDR_IN to;mem_zero(&b,sizeof(b));
 if(g_cn_peers[i].used&&ln_candidate(l->ip)&&cn_route(&g_cn_peers[i],&p,&to)&&sr176_is_relay_addr(&to,sizeof(to))){
  b.used=1;b.virt=p.virt_ip;b.logical=p.logical_port;b.ip=l->ip;b.port=l->port;
  b.rx=l->rx;b.tx=l->tx;b.rxvalid=l->rxvalid;b.txvalid=l->txvalid;
 }
 cn_lock();if(g_ln_seen==g_ln_serial)g_ln_bind[i]=b;cn_unlock();
}
/* Packet paths use only a locked copy; no native/UI calls from socket threads. */
static int cn_lan_out(DWORD virt,SOCKADDR_IN*to){DWORD i,now=pGetTickCount();int ok=0;
 cn_lock();for(i=0;i<16;i++){LN_BIND*b=&g_ln_bind[i];if(b->used&&b->virt==virt&&b->txvalid&&now-b->tx<LN_LEASE){to->sin_family=AF_INET;to->sin_addr.s_addr=b->ip;to->sin_port=b->port;ok=1;break;}}cn_unlock();return ok;
}
static int cn_lan_in(SOCKADDR_IN*from){DWORD i,now=pGetTickCount();int ok=0;
 if(!from||from->sin_family!=AF_INET)return 0;
 cn_lock();for(i=0;i<16;i++){LN_BIND*b=&g_ln_bind[i];if(b->used&&b->ip==from->sin_addr.s_addr&&b->port==from->sin_port){from->sin_addr.s_addr=b->virt;from->sin_port=b->logical;ok=(b->rxvalid&&now-b->rx<LN_LEASE)?1:-1;break;}}cn_unlock();return ok;
}
static int ln_source(CN_PEER*p,CN_RECEIVED*r){SOCKADDR_IN a=r->from;SR176_PEER peer;SOCKADDR_IN to;
 return !r->relay&&cn_route(p,&peer,&to)&&cn_lan_in(&a)>0&&a.sin_addr.s_addr==peer.virt_ip&&a.sin_port==peer.logical_port;
}
/* The connected UDP helper chooses the primary Windows route; no packet sent.
 * Separate cache from directory metadata, refreshed every five seconds. */
static DWORD ln_local_ip(void){
 P_socket ps;P_connect pc;P_getsockname pg;P_closesocket pcl;SOCKET s;SOCKADDR_IN dst,a;INT n=sizeof(a);DWORD ip=0;
 ps=(P_socket)wsproc("socket");pc=(P_connect)wsproc("connect");pg=(P_getsockname)wsproc("getsockname");pcl=(P_closesocket)wsproc("closesocket");
 if(!ps||!pc||!pg||!pcl)return 0;s=ps(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(s==INVALID_SOCKET)return 0;
 mem_zero(&dst,sizeof(dst));dst.sin_family=AF_INET;dst.sin_addr.s_addr=g_srd_cfg.ip;dst.sin_port=g_srd_cfg.port_net;mem_zero(&a,sizeof(a));
 if(dst.sin_addr.s_addr&&dst.sin_port&&pc(s,&dst,sizeof(dst))==0&&pg(s,&a,&n)==0&&n>=sizeof(a)&&a.sin_family==AF_INET)ip=a.sin_addr.s_addr;
 pcl(s);return ln_private(ip)?ip:0;
}
static int ln_send_raw(const BYTE*b,const SOCKADDR_IN*to){
 if(g_game_socket==INVALID_SOCKET)return 0;if(!g_cn_sendto)g_cn_sendto=(P_sendto)wsproc("sendto");
 return g_cn_sendto&&g_cn_sendto(g_game_socket,(const char*)b,LN_BYTES,0,to,sizeof(*to))==LN_BYTES;
}
static void ln_packet(BYTE*b,DWORD type,CN_PEER*p){cn_packet(b,type,p,0,0,0,0,p->epoch);mem_zero(b+64,40);}
static void ln_accept(CN_RECEIVED*r,CN_PEER*p,DWORD i){
 BYTE*b=r->data,out[LN_BYTES];LN_PEER*l=&g_ln[i];DWORD type=b[5],now=pGetTickCount(),ip,j;WORD port;
 if(r->bytes!=LN_BYTES||b[60]||rd32le(b+48)||rd32le(b+52)||rd32le(b+56)||!cn_epoch_equal(b+40,g_cn_epoch)||!cn_equal(p->epoch,b+32,8)||!(p->epoch[0]|p->epoch[1]))goto reject;
 if(type==LN_OFFER){
  {SR176_PEER peer;SOCKADDR_IN original;if(!cn_route(p,&peer,&original)||!sr176_is_relay_addr(&original,sizeof(original)))goto reject;}
  if(!cn_source(p,r)||b[70]||b[71]||!ln_nonzero(b+72)||ln_nonzero(b+88))goto reject;
  ip=rd32le(b+64);port=(WORD)(b[68]|((WORD)b[69]<<8));if(!ln_candidate(ip)||!port)goto reject;
  for(j=0;j<16;j++)if(j!=i&&g_cn_peers[j].used&&g_ln[j].ip==ip&&g_ln[j].port==port)goto reject;
  if(l->ip!=ip||l->port!=port||!cn_equal(l->remote,b+72,16)){
   l->rxvalid=l->txvalid=l->armed=0;l->ip=ip;l->port=port;memcpy(l->remote,b+72,16);l->probe=now-1000;
   if(l->logs++<8)m109_atomic_line("CI13 LAN candidate received; awaiting direct challenge");ln_publish(i);
  }return;
 }
 if(r->relay||r->from.sin_family!=AF_INET||!ln_candidate(l->ip)||r->from.sin_addr.s_addr!=l->ip||r->from.sin_port!=l->port||rd32le(b+64)||rd32le(b+68)||!ln_nonzero(b+88))goto reject;
 if(type==LN_PROBE){
  if(!l->ready||!cn_equal(b+72,l->token,16))goto reject;
  /* A valid probe names this connection's random token received through the
   * established path. Translate subsequent data to this existing peer only. */
  l->rx=now;l->rxvalid=1;ln_publish(i);
  ln_packet(out,LN_REPLY,p);memcpy(out+72,b+72,32);ln_send_raw(out,&r->from);return;
 }
 if(type!=LN_REPLY||!l->armed||now-l->probe>=1000||!cn_equal(b+72,l->remote,16)||!cn_equal(b+88,l->challenge,16))goto reject;
 l->armed=0;if(!l->txvalid&&l->logs++<8)m109_atomic_line("CI13 LAN route validated; direct override active");l->tx=now;l->txvalid=1;ln_publish(i);return;
reject:g_cn_rejected++;
}
static void ln_pump(DWORD now){
 DWORD i,ip,serial;BYTE b[LN_BYTES];CN_PEER*p;LN_PEER*l;SOCKADDR_IN to;
 cn_lock();serial=g_ln_serial;cn_unlock();if(serial!=g_ln_seen){ln_clear();g_ln_seen=serial;}
 if(!g_ln_checked||now-g_ln_local_tick>=5000){
  ip=ln_local_ip();g_ln_local_tick=now;g_ln_checked=1;
  if(ip!=g_ln_local){char line[40];for(i=0;i<16;i++)ln_reset(i);g_ln_local=ip;memcpy(line,"CI13 LAN local ip=",18);u32hex(line+18,ip);m109_atomic_line(line);}
 }
 if(!g_ln_local||!g_game_port_net)return;
 for(i=0;i<16;i++){
  p=&g_cn_peers[i];l=&g_ln[i];if(!p->used||!(p->epoch[0]|p->epoch[1]))continue;
  {SR176_PEER peer;SOCKADDR_IN original;if(!cn_route(p,&peer,&original)||!sr176_is_relay_addr(&original,sizeof(original))){ln_reset(i);continue;}}
  if(l->txvalid&&now-l->tx>=LN_LEASE){l->txvalid=0;if(l->logs++<8)m109_atomic_line("CI13 LAN lease expired; original route restored");ln_publish(i);}
  if(!l->ready){if(!host_random(l->token,16)||!ln_nonzero(l->token))continue;l->ready=1;l->offer=now-5000;}
  if(now-l->offer>=5000){
   l->offer=now;ln_packet(b,LN_OFFER,p);wr32le(b+64,g_ln_local);b[68]=(BYTE)g_game_port_net;b[69]=(BYTE)(g_game_port_net>>8);memcpy(b+72,l->token,16);
   /* Offers always use original routing, keeping relay fallback viable. */
   {SR176_PEER peer;SOCKADDR_IN original;if(cn_route(p,&peer,&original)&&sr176_is_relay_addr(&original,sizeof(original)))sr176_ensure_hello(g_game_socket,g_cn_sid,0);}
   cn_emit(p,b,LN_BYTES);
  }
  if(ln_candidate(l->ip)&&l->port&&now-l->probe>=1000){
   l->probe=now;l->armed=0;if(!host_random(l->challenge,16)||!ln_nonzero(l->challenge))continue;
   ln_packet(b,LN_PROBE,p);memcpy(b+72,l->remote,16);memcpy(b+88,l->challenge,16);
   mem_zero(&to,sizeof(to));to.sin_family=AF_INET;to.sin_addr.s_addr=l->ip;to.sin_port=l->port;l->armed=ln_send_raw(b,&to);
  }
 }
}
