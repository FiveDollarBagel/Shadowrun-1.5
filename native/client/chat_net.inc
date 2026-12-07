/* CI10: UI-thread chat transport, using the established match mesh.
 * RHP1 version 2 is deliberately consumed by older HOST1 clients too: their
 * version/size rejection produces the established nonzero type-0 tombstone.
 * Text is sent only after a CI10 challenge exchange. No gameplay packet,
 * peer map, admission grant, direct-first counter or relay lease is changed.
 * See CI10-DEVELOPMENT.txt for the wire format and native identity evidence.
 */
#define CN_HEADER 64UL
#define CN_MAX (CN_HEADER+320UL)
#define CN_RX 64UL
/* Keep room for new chat while older lines wait for a missing receipt. */
#define CN_FRESH_LIMIT 16UL
#define CN_PENDING 32UL
#define CN_FAST_MS 10000UL
#define CN_EXPIRE_MS 90000UL
#define CN_RETRY_MS 750UL
#define CN_RECOVERY_RETRY_MS 3000UL
#define CN_DATA 16
#define CN_ACK 17
#define CN_HELLO 18
#define CN_WELCOME 19
typedef struct {DWORD used,tag,side;WORD name[33];DWORD epoch[2],hello,high,bits[2],probe;} CN_PEER;
typedef struct {DWORD used,seq,side,team,mask,start,last,canceled;WORD text[161];} CN_PENDING_LINE;
typedef struct {DWORD bytes,relay;SOCKADDR_IN from;BYTE outer[44],data[CN_MAX];} CN_RECEIVED;
/* CI11: passive timing of existing challenges; no new wire traffic. */
typedef struct {DWORD sent,armed,rtt,updated,valid;} CN_TIMING;
static CN_TIMING g_cn_timing[16];
static BYTE g_cn_relay_probe[16];
static void ln_clear(void);
static void ln_reset(DWORD);
static void ln_pump(DWORD);
static void ln_accept(CN_RECEIVED*,CN_PEER*,DWORD);
static int ln_source(CN_PEER*,CN_RECEIVED*);
static CN_PEER g_cn_peers[16];static CN_PENDING_LINE g_cn_pending[CN_PENDING];
static CN_RECEIVED g_cn_rx[CN_RX];static volatile DWORD g_cn_lock;
static DWORD g_cn_head,g_cn_tail,g_cn_connection,g_cn_epoch[2],g_cn_seq,g_cn_pump_tick,g_cn_probe_seq;
static BYTE g_cn_sid[8];static DWORD g_cn_active,g_cn_side=0xffffffffUL,g_cn_remote;
static void hm1_clear(void);
static void hm1_reset(DWORD);
static void hm1_pump(DWORD);
static void hm1_accept(CN_RECEIVED*,CN_PEER*,DWORD);
static DWORD g_cn_received,g_cn_delivered,g_cn_expired,g_cn_rejected,g_cn_overflow;
static P_sendto g_cn_sendto;
static void cn_lock(void){while(__atomic_exchange_n(&g_cn_lock,1,__ATOMIC_ACQUIRE)){} }
static void cn_unlock(void){__atomic_store_n(&g_cn_lock,0,__ATOMIC_RELEASE);}
static int cn_equal(const void*a,const void*b,DWORD n){return sr176_bytes_equal((const BYTE*)a,(const BYTE*)b,n);}
static int cn_epoch_equal(const BYTE*p,const DWORD*e){return rd32le(p)==e[0]&&rd32le(p+4)==e[1];}
static SR176_PEERID cn_id(DWORD tag){
 XNADDR x;DWORD j;mem_zero(&x,sizeof(x));x.abEnet[0]=2;x.abEnet[1]=(BYTE)tag;x.abEnet[2]=(BYTE)(tag>>8);x.abEnet[3]=(BYTE)(tag>>16);x.abEnet[4]=(BYTE)(tag>>24);x.abEnet[5]=1;
 for(j=0;j<20;j++)x.abOnline[j]=(BYTE)(0x80+j+(tag&31));return sr176_peer_id(g_cn_sid,&x);
}
/* Called before the existing SR76 linearizer can mutate routes. The socket
 * thread only copies bounded input. It never reads native objects or uses XUI.
 * All recognized control bytes are neutralized, including malformed packets.
 */
static int cn_wire(char*buf,DWORD bytes,void*from,INT*fromlen){
 BYTE *p=(BYTE*)buf;DWORD n=bytes,relay=0;CN_RECEIVED*r;SOCKADDR_IN*a=(SOCKADDR_IN*)from;
 if(!p)return 0;
 if(bytes>=44&&p[0]=='S'&&p[1]=='R'&&p[2]=='7'&&p[3]=='6'){p+=44;n-=44;relay=1;}
 if(n<6||rd32le(p)!=HOST_MAGIC||p[4]!=2||p[5]<CN_DATA||p[5]>22)return 0;
 if(!g_cl_installed||n<CN_HEADER||n>CN_MAX||!from||!fromlen||*fromlen<(INT)sizeof(SOCKADDR_IN))goto consumed;
 cn_lock();if(g_cn_head-g_cn_tail>=CN_RX){g_cn_overflow++;cn_unlock();goto consumed;}
 r=&g_cn_rx[g_cn_head%CN_RX];r->bytes=n;r->relay=relay;r->from=*(SOCKADDR_IN*)from;
 if(relay)memcpy(r->outer,buf,44);memcpy(r->data,p,n);g_cn_head++;cn_unlock();
consumed:
 /* The existing receive wrappers still translate the tombstone's address.
  * Give them an existing virtual source (or zero), so chat cannot teach a new
  * endpoint or increment direct-first routing heuristics. Queue kept raw source. */
 if(a&&fromlen&&*fromlen>=(INT)sizeof(*a)){
  DWORD ip=0;WORD port=0;
  if(relay&&sr176_is_relay_addr(a,*fromlen)&&sr176_frame_valid((BYTE*)buf,bytes)){
   SR176_PEER*q=sr176_peer_by_id((BYTE*)buf+8,sr176_rd_peer((BYTE*)buf+16));
   if(q){ip=q->virt_ip;port=q->logical_port;}
  }else if(!relay&&a->sin_family==AF_INET){SR_PEER_MAP*m=peer_map_by_route(a->sin_addr.s_addr,a->sin_port);if(m){ip=m->virt_ip;port=m->virt_port;}}
  mem_zero(a,sizeof(*a));a->sin_family=AF_INET;a->sin_addr.s_addr=ip;a->sin_port=port;
 }
 return 1;
}
static void cn_clear(void){
 hm1_clear();
 ln_clear();
 mem_zero(g_cn_timing,sizeof(g_cn_timing));mem_zero(g_cn_peers,sizeof(g_cn_peers));mem_zero(g_cn_pending,sizeof(g_cn_pending));
 mem_zero(g_cn_sid,8);g_cn_epoch[0]=g_cn_epoch[1]=0;g_cn_active=0;g_cn_side=0xffffffffUL;
 cn_lock();g_cn_tail=g_cn_head;cn_unlock();
}
/* Capture SID and roster under the same recursive native network lock.
 * Native 639E00 builds XNetXnAddrToInAddr's KID from its second argument+2;
 * 65BE87 supplies manager+ADC. Unlike XSession handles this is the actual
 * connected GameManager, not the concurrent party session.
 */
static int cn_capture(MI_ROSTER_SNAPSHOT*s,BYTE*sid,DWORD*connection){
 DWORD base=g_fov_base,m=base+0x153e520,i,nonzero=0;int ok=0;
 *connection=0;mem_zero(sid,8);mem_zero(s,sizeof(*s));
 ((MI_ROSTER_LOCK)(ULONG_PTR)(base+0x231550))();
 if(!guide72_range(m,0xe2c,0)||cd_u32(m,0x68)!=7)goto done;
 *connection=cd_u32(m,0xe28);
 if(!*connection||*(BYTE*)(ULONG_PTR)(m+0xadc)||*(BYTE*)(ULONG_PTR)(m+0xadd))goto done;
 for(i=0;i<8;i++){sid[i]=*(BYTE*)(ULONG_PTR)(m+0xade+i);nonzero|=sid[i];}
 if(!nonzero)goto done;
 mi_roster_capture(base,s);ok=s->complete;
done:((MI_ROSTER_LOCK)(ULONG_PTR)(base+0x231560))();return ok;
}
static int cn_sync(void){
 MI_ROSTER_SNAPSHOT roster;BYTE sid[8];DWORD connection,i,j,mask=0,tag=local_instance_tag(),local=16;
 if(!cn_capture(&roster,sid,&connection)){
  if(g_cn_active||connection!=g_cn_connection)cn_clear();g_cn_connection=connection;g_cn_remote=0;return 0;
 }
 for(i=0;i<roster.count;i++)if(roster.player[i].xuid_hi==0x53485255UL&&roster.player[i].xuid_lo==tag)local=i;
 if(local==16){cn_clear();g_cn_remote=0;return 0;}
 if(!g_cn_active||connection!=g_cn_connection||!cn_equal(sid,g_cn_sid,8)){
  if(g_cn_active){g_cl_count=g_cl_scroll=0;g_cl_dirty=1;}
  cn_clear();g_cn_connection=connection;memcpy(g_cn_sid,sid,8);
  if(!host_random((BYTE*)g_cn_epoch,8)||!(g_cn_epoch[0]|g_cn_epoch[1]))return 0;
  g_cn_active=1;m109_atomic_line("CI10 chat session ready");
 }
 g_cn_side=roster.player[local].team;g_cn_remote=0;
 /* Stable peer slots keep pending recipient masks valid when roster order changes. */
 for(i=0;i<16;i++)if(g_cn_peers[i].used){
  for(j=0;j<roster.count;j++)if(roster.player[j].xuid_hi==0x53485255UL&&roster.player[j].xuid_lo==g_cn_peers[i].tag)break;
  if(j==roster.count){hm1_reset(i);ln_reset(i);mem_zero(&g_cn_timing[i],sizeof(CN_TIMING));mem_zero(&g_cn_peers[i],sizeof(CN_PEER));for(j=0;j<CN_PENDING;j++){if(g_cn_pending[j].mask&(1UL<<i))g_cn_pending[j].canceled=1;g_cn_pending[j].mask&=~(1UL<<i);}}
 }
 for(j=0;j<roster.count;j++){
  MI_ROSTER_PLAYER*p=&roster.player[j];if(j==local)continue;g_cn_remote++;
  if(p->xuid_hi!=0x53485255UL)continue;
  for(i=0;i<16;i++)if(g_cn_peers[i].used&&g_cn_peers[i].tag==p->xuid_lo)break;
  if(i==16){for(i=0;i<16&&g_cn_peers[i].used;i++){}if(i==16)continue;g_cn_peers[i].used=1;g_cn_peers[i].tag=p->xuid_lo;}
  g_cn_peers[i].side=p->team;memcpy(g_cn_peers[i].name,p->name,sizeof(p->name));mask|=1UL<<i;
 }
 for(i=0;i<CN_PENDING;i++)if(g_cn_pending[i].used){
  CN_PENDING_LINE*p=&g_cn_pending[i];DWORD old=p->mask;p->mask&=mask;
  if(p->team){if(p->side!=g_cn_side)p->mask=0;else for(j=0;j<16;j++)if(g_cn_peers[j].side!=p->side)p->mask&=~(1UL<<j);}
  if(old!=p->mask)p->canceled=1;
 }
 return 1;
}
static int cn_route(CN_PEER*p,SR176_PEER*peer,SOCKADDR_IN*to){
 SR176_PEER*q=sr176_peer_by_id(g_cn_sid,cn_id(p->tag));SR_PEER_MAP*m;
 if(!q||!q->virt_ip||!q->logical_port)return 0;*peer=*q;m=peer_map_by_virtual(q->virt_ip);
 if(!m||!m->route_ip||!m->route_port)return 0;
 mem_zero(to,sizeof(*to));to->sin_family=AF_INET;to->sin_addr.s_addr=m->route_ip;to->sin_port=m->route_port;return 1;
}
static void cn_packet(BYTE*b,DWORD type,CN_PEER*p,DWORD seq,DWORD team,DWORD side,const WORD*text,const DWORD*dest_epoch){
 DWORD i,n=0;if(text)while(n<160&&text[n])n++;
 mem_zero(b,CN_HEADER);wr32le(b,HOST_MAGIC);b[4]=2;b[5]=(BYTE)type;b[6]=(BYTE)CN_HEADER;
 memcpy(b+8,g_cn_sid,8);wr32le(b+16,local_instance_tag());wr32le(b+20,0x53485255UL);wr32le(b+24,p->tag);wr32le(b+28,0x53485255UL);
 memcpy(b+32,g_cn_epoch,8);if(dest_epoch)memcpy(b+40,dest_epoch,8);
 wr32le(b+48,seq);wr32le(b+52,team);wr32le(b+56,side);b[60]=(BYTE)n;
 for(i=0;i<n;i++){b[64+i*2]=(BYTE)text[i];b[65+i*2]=(BYTE)(text[i]>>8);}
}
static int cn_emit_path(CN_PEER*p,const BYTE*b,DWORD bytes,int use_relay){
 BYTE wire[CN_MAX+44];SR176_PEER peer;SOCKADDR_IN to;DWORD n=bytes;int r;
 if(g_game_socket==INVALID_SOCKET||!g_game_port_net||!cn_route(p,&peer,&to))return 0;
 if(!g_cn_sendto)g_cn_sendto=(P_sendto)wsproc("sendto");if(!g_cn_sendto)return 0;
 /* All sends still require the original roster peer and an established map.
  * Alternate chat traffic uses a private destination, never a gameplay route change. */
 if(use_relay && sr176_relay_ready()){
  to.sin_addr.s_addr=g_srd_cfg.ip;to.sin_port=g_srd_cfg.port_net;
 }else if(b[5]!=20)cn_lan_out(peer.virt_ip,&to);
 if(sr176_is_relay_addr(&to,sizeof(to))){
  /* Renew the sender's relay registration during discovery, even when no
   * peer has completed chat setup. The existing helper rate-limits per room. */
  if(b[5]==CN_HELLO)sr176_ensure_hello(g_game_socket,g_cn_sid,0);
  /* Private buffer and sequence: do not touch gameplay's shared send scratch. */
  mem_zero(wire,44);wire[0]='S';wire[1]='R';wire[2]='7';wire[3]='6';wire[4]=1;wire[5]=SR176_TYPE_DATA;
  memcpy(wire+8,g_cn_sid,8);sr176_wr_peer(wire+16,cn_id(local_instance_tag()));sr176_wr_peer(wire+24,peer.peer);
  sr176_wr_port(wire+32,g_game_port_net);sr176_wr_port(wire+34,peer.logical_port);sr176_wr16be(wire+40,(WORD)bytes);
  memcpy(wire+44,b,bytes);n+=44;
 }else memcpy(wire,b,bytes);
 r=g_cn_sendto(g_game_socket,(char*)wire,(INT)n,0,&to,sizeof(to));return r==(int)n;
}
static int cn_emit(CN_PEER*p,const BYTE*b,DWORD bytes){
 return cn_emit_path(p,b,bytes,0);
}
static int cn_source(CN_PEER*p,CN_RECEIVED*r){
 SR176_PEER peer;SOCKADDR_IN to;BYTE*h=r->outer;
 if(r->from.sin_family!=AF_INET||!cn_route(p,&peer,&to))return 0;
 if(ln_source(p,r))return 1;
 if(r->relay){
  if(!sr176_is_relay_addr(&r->from,sizeof(r->from))||!sr176_frame_valid(h,r->bytes+44)||h[5]!=SR176_TYPE_DATA)return 0;
  return cn_equal(h+8,g_cn_sid,8)&&sr176_peerid_equal(sr176_rd_peer(h+16),peer.peer)&&sr176_peerid_equal(sr176_rd_peer(h+24),cn_id(local_instance_tag()))&&sr176_rd_port(h+34)==g_game_port_net;
 }
 /* Raw IP/port must be the already established direct route. A relay endpoint
  * is never sufficient without a validated SR76 source/destination identity. */
 return !sr176_is_relay_addr(&to,sizeof(to))&&r->from.sin_addr.s_addr==to.sin_addr.s_addr&&r->from.sin_port==to.sin_port;
}
static int cn_seen(CN_PEER*p,DWORD seq,int commit){
 DWORD d,b;
 if(!seq)return 1;
 if(seq>p->high){
  if(commit){d=seq-p->high;if(d>=64)p->bits[0]=p->bits[1]=0;
   else if(d>=32){p->bits[1]=p->bits[0]<<(d-32);p->bits[0]=0;}
   else if(d){p->bits[1]=(p->bits[1]<<d)|(p->bits[0]>>(32-d));p->bits[0]<<=d;}
   p->high=seq;p->bits[0]|=1;}
  return 0;
 }
 d=p->high-seq;if(d>=64)return 2;b=1UL<<(d&31);if(p->bits[d>>5]&b)return 1;
 if(commit)p->bits[d>>5]|=b;return 0;
}
static int cn_history(const CL_LINE*line){
 if(!cl_reserve())return 0;g_cl_lines[g_cl_count++]=*line;
 if(cl_state()==2&&g_cl_scroll)g_cl_scroll++;g_cl_dirty=1;return 1;
}
static void cn_notice(const WORD*message){
 CL_LINE line;mem_zero(&line,sizeof(line));mi_add(line.name,33,L"Chat");mi_add(line.text,161,message);line.side=0xffffffffUL;line.sent=pGetTickCount();cn_history(&line);
}
static void cn_accept(CN_RECEIVED*r){
 BYTE*b=r->data,reply[CN_MAX];DWORD type=b[5],tag=rd32le(b+16),i,j,n,seq,team,side,epoch[2];CN_PEER*p;CL_LINE line;
 if(!g_cn_active||b[6]!=64||b[7]||b[61]||b[62]||b[63]||!cn_equal(b+8,g_cn_sid,8)||rd32le(b+20)!=0x53485255UL||rd32le(b+28)!=0x53485255UL||rd32le(b+24)!=local_instance_tag())goto reject;
 for(i=0;i<16;i++)if(g_cn_peers[i].used&&g_cn_peers[i].tag==tag)break;if(i==16)goto reject;p=&g_cn_peers[i];
 if(type==22&&r->bytes==96&&rd32le(b+64)==0x31544d48UL){hm1_accept(r,p,i);return;}
 if(type>=20){ln_accept(r,p,i);return;}
 if(!cn_source(p,r))goto reject;
 n=b[60];seq=rd32le(b+48);team=rd32le(b+52);side=rd32le(b+56);epoch[0]=rd32le(b+32);epoch[1]=rd32le(b+36);
 if(!(epoch[0]|epoch[1])||n>160||r->bytes!=CN_HEADER+n*2||team>1)goto reject;
 if(type==CN_HELLO||type==CN_WELCOME){
  if(n||!seq||team||side)goto reject;
  if(type==CN_HELLO){if(rd32le(b+40)||rd32le(b+44))goto reject;cn_packet(reply,CN_WELCOME,p,seq,0,0,0,epoch);cn_emit_path(p,reply,CN_HEADER,r->relay);return;}
  if(!cn_epoch_equal(b+40,g_cn_epoch)||seq!=p->probe)goto reject;p->probe=0;
  /* Only the current, successfully sent challenge can produce a sample. */
  if(g_cn_timing[i].armed){
   DWORD now=pGetTickCount(),elapsed=now-g_cn_timing[i].sent;
   g_cn_timing[i].armed=0;g_cn_timing[i].valid=elapsed<15000;
   g_cn_timing[i].rtt=elapsed;g_cn_timing[i].updated=now;
  }else g_cn_timing[i].valid=0;
  if(!cn_equal(p->epoch,epoch,8)){
   hm1_reset(i);ln_reset(i);
   if(p->epoch[0]|p->epoch[1])for(j=0;j<CN_PENDING;j++){if(g_cn_pending[j].mask&(1UL<<i))g_cn_pending[j].canceled=1;g_cn_pending[j].mask&=~(1UL<<i);}
   memcpy(p->epoch,epoch,8);p->high=p->bits[0]=p->bits[1]=0;}return;
 }
 if(!seq||!cn_epoch_equal(b+40,g_cn_epoch)||!cn_equal(p->epoch,epoch,8))goto reject;
 if(type==CN_ACK){
  if(n||team||side)goto reject;
  for(j=0;j<CN_PENDING;j++)if(g_cn_pending[j].used&&g_cn_pending[j].seq==seq)g_cn_pending[j].mask&=~(1UL<<i);return;
 }
 if(type!=CN_DATA||!n||(team&&(side>1||side!=p->side||side!=g_cn_side)))goto reject;
 mem_zero(&line,sizeof(line));for(j=0;j<n;j++){WORD c=(WORD)(b[64+j*2]|((WORD)b[65+j*2]<<8));if(c<32||c==127||(c>=0xd800&&c<=0xdfff))goto reject;line.text[j]=c;}
 j=cn_seen(p,seq,0);if(j==2)goto reject; /* Too old to prove receipt: never falsely ACK. */
 if(!j){
  line.team=team;line.side=p->side;line.sent=pGetTickCount();memcpy(line.name,p->name,sizeof(line.name));
  if(!cn_history(&line))return;cn_seen(p,seq,1);g_cn_received++;
 }
 cn_packet(reply,CN_ACK,p,seq,0,0,0,p->epoch);cn_emit_path(p,reply,CN_HEADER,r->relay);return;
reject:g_cn_rejected++;
}
/* Reserve before appending the local echo. No dropped draft on queue pressure. */
static int cn_send(const CL_LINE*line){
 DWORD i,j,mask=0,now,fresh=0;CN_PENDING_LINE*p=0;
 if(!cn_sync()){
  /* Preserve local solo chat, but never present a remote send as successful
   * when the native identity has not yet become available. */
  MI_ROSTER_SNAPSHOT roster;mi_roster_capture(g_fov_base,&roster);
  if(roster.complete&&roster.count>1){cn_notice(L"Connection not ready for chat. Your draft has been kept.");return 0;}return 1;
 }
 if(line->team&&g_cn_side>1){cn_notice(L"Choose a team before sending team chat. Your draft has been kept.");return 0;}
 for(j=0;j<16;j++)if(g_cn_peers[j].used&&(!line->team||g_cn_peers[j].side==g_cn_side))mask|=1UL<<j;
 if(!mask)return 1;
 now=pGetTickCount();
 for(i=0;i<CN_PENDING;i++){
  if(g_cn_pending[i].used){
   if(now-g_cn_pending[i].start<CN_FAST_MS)fresh++;
  }else if(!p)p=&g_cn_pending[i];
 }
 if(!p||fresh>=CN_FRESH_LIMIT){cn_notice(L"Chat is still sending earlier messages. Your draft has been kept.");return 0;}
 mem_zero(p,sizeof(*p));p->used=1;p->mask=mask;p->seq=++g_cn_seq;if(!p->seq)p->seq=++g_cn_seq;
 p->side=g_cn_side;p->team=line->team;p->start=now;p->last=now-CN_RETRY_MS;memcpy(p->text,line->text,sizeof(p->text));return 1;
}
static void cn_pump(void){
 CN_RECEIVED r;BYTE b[CN_MAX];DWORD i,j,now,n;CN_PENDING_LINE*p;CN_PEER*q;
 if(!g_cl_installed)return;now=pGetTickCount();
 cn_lock();i=g_cn_head!=g_cn_tail;cn_unlock();
 if(g_cn_active&&!i&&now-g_cn_pump_tick<100)return;g_cn_pump_tick=now;
 if(!cn_sync())return;
 /* Bound per-frame work even if traffic arrives continuously. */
 for(i=0;i<CN_RX;i++){
  cn_lock();if(g_cn_head==g_cn_tail){cn_unlock();break;}r=g_cn_rx[g_cn_tail%CN_RX];g_cn_tail++;cn_unlock();cn_accept(&r);
 }
 for(j=0;j<16;j++){
  q=&g_cn_peers[j];if(!q->used)continue;
  if(!q->hello||now-q->hello>=((q->epoch[0]|q->epoch[1])?5000UL:1000UL)){
   /* A still-outstanding challenge means that the preferred path did not
    * return a receipt. Alternate it with the configured relay on retries. */
   int alternate=q->probe && !g_cn_relay_probe[j];
   g_cn_relay_probe[j]=(BYTE)alternate;
   q->hello=now?now:1;q->probe=++g_cn_probe_seq;if(!q->probe)q->probe=++g_cn_probe_seq;
   cn_packet(b,CN_HELLO,q,q->probe,0,0,0,0);
   g_cn_timing[j].sent=pGetTickCount();g_cn_timing[j].armed=cn_emit_path(q,b,CN_HEADER,alternate);
  }
 }
 ln_pump(now);hm1_pump(now);
 for(i=0;i<CN_PENDING;i++){
  p=&g_cn_pending[i];if(!p->used)continue;
  if(!p->mask){p->used=0;if(p->canceled)cn_notice(L"Pending chat delivery stopped: a recipient left, reconnected, or changed teams.");else g_cn_delivered++;continue;}
  DWORD age=now-p->start;
  if(age>=CN_EXPIRE_MS){
   p->used=0;g_cn_expired++;
   cn_notice(L"One or more players did not confirm receipt of your chat message.");
   continue;
  }
  if(now-p->last<(age<CN_FAST_MS?CN_RETRY_MS:CN_RECOVERY_RETRY_MS))continue;
  p->last=now;n=0;while(n<160&&p->text[n])n++;
  for(j=0;j<16;j++)if(p->mask&(1UL<<j)){
   q=&g_cn_peers[j];if(!(q->epoch[0]|q->epoch[1]))continue;
   cn_packet(b,CN_DATA,q,p->seq,p->team,p->side,p->text,q->epoch);cn_emit_path(q,b,CN_HEADER+n*2,(age/CN_RECOVERY_RETRY_MS)&1);
  }
 }
}

static DWORD cn_local_side(void){return g_cn_active?g_cn_side:0xffffffffUL;}

/* UI thread only. Reject stale values and old-session snapshots even before
 * the next transport pump has observed disconnect/rejoin. Zero ms is valid. */
static int cn_peer_rtt(DWORD tag,DWORD hi,DWORD *ms){
 MI_ROSTER_SNAPSHOT roster;BYTE sid[8];DWORD connection,i,j;
 if(!g_cn_active||hi!=0x53485255UL||!cn_capture(&roster,sid,&connection)||connection!=g_cn_connection||!cn_equal(sid,g_cn_sid,8))return 0;
 for(j=0;j<roster.count;j++)if(roster.player[j].xuid_lo==tag&&roster.player[j].xuid_hi==hi)break;
 if(j==roster.count)return 0;
 for(i=0;i<16;i++)if(g_cn_peers[i].used&&g_cn_peers[i].tag==tag){
  CN_TIMING *t=&g_cn_timing[i];
  if(!t->valid||pGetTickCount()-t->updated>=15000)return 0;
  *ms=t->rtt;return 1;
 }
 return 0;
}

/* CI12: read-only current outbound chat/game peer-map route. Direct does
 * not imply LAN: it may be the peer's public endpoint. Never force a route. */
static DWORD cn_peer_route(DWORD tag,DWORD hi){
 MI_ROSTER_SNAPSHOT roster;BYTE sid[8];DWORD connection,i,j;
 SR176_PEER peer;SOCKADDR_IN to;
 if(!g_cn_active||hi!=0x53485255UL||!cn_capture(&roster,sid,&connection)||connection!=g_cn_connection||!cn_equal(sid,g_cn_sid,8))return 0;
 for(j=0;j<roster.count;j++)if(roster.player[j].xuid_lo==tag&&roster.player[j].xuid_hi==hi)break;
 if(j==roster.count)return 0;
 for(i=0;i<16;i++)if(g_cn_peers[i].used&&g_cn_peers[i].tag==tag){
  if(!cn_route(&g_cn_peers[i],&peer,&to))return 0;
  if(cn_lan_out(peer.virt_ip,&to))return 3;
  return sr176_is_relay_addr(&to,sizeof(to))?2:1;
 }
 return 0;
}

#include "chat_lan.inc"
