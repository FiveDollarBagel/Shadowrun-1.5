/* HM1: UI-only player-to-current-host RTT and outbound route.
 * Each client samples its OWN host conduit; native filtered half-RTT is
 * doubled, exactly as CI20. Remote rows carry that player's self-report,
 * never the viewer-to-peer challenge RTT. No native or routing writes.
 * RHP1/v2 type 22 has a distinct 96-byte HMT1 variant. Legacy clients
 * consume it before native route processing, then reject its non-LN size.
 * The existing LAN reply stays 104 bytes and unchanged. No chat text/ACK,
 * native gameplay message, directory or dedicated-server change is needed.
 */
#define HM1_BYTES 96UL
#define HM1_TTL 15000UL
#define HM1_MAGIC 0x31544d48UL
typedef struct {DWORD valid,host_id,is_host,measured,ms,route,received,seq;} HM1_REMOTE;
static HM1_REMOTE g_hm1_remote[16];
static DWORD g_hm1_connection,g_hm1_endpoint,g_hm1_birth,g_hm1_stamp,g_hm1_warm;
static BYTE g_hm1_sid[8];
static DWORD g_hm1_sent,g_hm1_started,g_hm1_sequence;
static void hm1_reset(DWORD i){if(i<16)mem_zero(&g_hm1_remote[i],sizeof(HM1_REMOTE));}
static void hm1_clear(void){
 mem_zero(g_hm1_remote,sizeof(g_hm1_remote));g_hm1_started=g_hm1_sent=g_hm1_sequence=0;
 g_hm1_connection=g_hm1_endpoint=g_hm1_birth=g_hm1_stamp=g_hm1_warm=0;
}
static void hm1_capture(HM1_SAMPLE*s){
 DWORD b=g_fov_base,m=b+0x153e520,h=0,e=0,c=0,i,nonzero=0,ip,birth,stamp,now,clock;int keep=0;
 float half;SR_PEER_MAP*map;SOCKADDR_IN to;XNKID kid;
 mem_zero(s,sizeof(*s));
 if(!b||!ms_signatures(b))goto reset;
 ((MI_ROSTER_LOCK)(ULONG_PTR)(b+0x231550))();
 if(!guide72_range(m,0x113c,0)||host_read(m,0x68)!=7||*(BYTE*)(ULONG_PTR)(m+0xadc)||*(BYTE*)(ULONG_PTR)(m+0xadd))goto done;
 for(i=0;i<8;i++){s->sid[i]=*(BYTE*)(ULONG_PTR)(m+0xade+i);nonzero|=s->sid[i];}if(!nonzero)goto done;
 c=host_read(m,0xe28);h=host_read(m,0xca8);
 if(!guide72_range(c,12,0)||!guide72_range(h,0xb08,0)||host_read(h,0x44)!=m||!*(BYTE*)(ULONG_PTR)(h+0x1b1))goto done;
 s->connection=c;s->host_id=host_read(h,0xdc);
 if(*(BYTE*)(ULONG_PTR)(h+0x1b0)){
  if(h!=host_read(m,0x1138)||!*(BYTE*)(ULONG_PTR)(m+0xaf8))goto done;
  s->valid=s->is_host=s->measured=1;goto done;
 }
 if(*(BYTE*)(ULONG_PTR)(m+0xaf8))goto done;
 e=host_read(h,0xb04);
 if(!guide72_range(e,0x1764,0)||host_read(e,0x50)!=h||host_read(e,0x170)!=2)goto done;
 s->valid=1;
 ip=host_read(e,0x158);ip=(ip>>24)|((ip>>8)&0xff00)|((ip<<8)&0xff0000)|(ip<<24);
 map=host_read(e,0x15c)==0?peer_map_by_virtual(ip):0;memcpy(kid.ab,s->sid,8);
 if(map&&peer_kid_equal(map,&kid)&&map->route_ip&&map->route_port){
  mem_zero(&to,sizeof(to));to.sin_family=AF_INET;to.sin_addr.s_addr=map->route_ip;to.sin_port=map->route_port;
  if(cn_lan_out(ip,&to))s->route=3;else s->route=sr176_is_relay_addr(&to,sizeof(to))?2:1;
 }
 birth=host_read(e,0x190);stamp=host_read(e,0x1748);
 if(host_read(e,0x174c)||host_read(e,0x1744))goto done;
 clock=host_read(b,0x158b948);if(!guide72_range(clock,1,0))goto done;
 now=((PFN_GetTickCount)(ULONG_PTR)clock)();
 if((DWORD)(now-stamp)>=HM1_TTL||(DWORD)(stamp-birth)>0x7fffffffUL)goto done;
 if(c!=g_hm1_connection||e!=g_hm1_endpoint||birth!=g_hm1_birth||!cn_equal(g_hm1_sid,s->sid,8)){
  g_hm1_connection=c;g_hm1_endpoint=e;g_hm1_birth=birth;g_hm1_stamp=stamp;g_hm1_warm=0;memcpy(g_hm1_sid,s->sid,8);
 }else if(stamp!=g_hm1_stamp){g_hm1_stamp=stamp;g_hm1_warm=1;}
 keep=1;if(!g_hm1_warm)goto done;
 half=*(const float*)(ULONG_PTR)(e+0x1758);if(!(half>=0.0f&&half<=5000.0f))goto done;
 s->ms=(DWORD)(half*2.0f+0.5f);s->measured=1;
 done:((MI_ROSTER_LOCK)(ULONG_PTR)(b+0x231560))();
 if(keep)return;
 reset:g_hm1_connection=g_hm1_endpoint=g_hm1_birth=g_hm1_stamp=g_hm1_warm=0;
}
static int hm1_current(const HM1_SAMPLE*s){return s->valid&&g_cn_active&&s->connection==g_cn_connection&&cn_equal(s->sid,g_cn_sid,8);}
static void hm1_row(DWORD tag,DWORD hi,const HM1_SAMPLE*self,HM1_SAMPLE*out){
 DWORD i,now=pGetTickCount?pGetTickCount():0;HM1_REMOTE*r;mem_zero(out,sizeof(*out));
 if(hi!=0x53485255UL||!self->valid)return;
 if(tag==local_instance_tag()){*out=*self;return;}
 if(!hm1_current(self))return;
 for(i=0;i<16;i++)if(g_cn_peers[i].used&&g_cn_peers[i].tag==tag){
  r=&g_hm1_remote[i];if(!r->valid||r->host_id!=self->host_id||(DWORD)(now-r->received)>=HM1_TTL)return;
  out->valid=1;out->host_id=r->host_id;out->is_host=r->is_host;out->measured=r->measured;out->ms=r->ms;out->route=r->route;return;
 }
}
static void hm1_accept(CN_RECEIVED*r,CN_PEER*p,DWORD i){
 BYTE*b=r->data;DWORD flags,seq,ms,route,j;HM1_SAMPLE self;HM1_REMOTE*q;
 if(i>=16||r->bytes!=HM1_BYTES||b[60]||rd32le(b+52)||rd32le(b+56)||rd32le(b+64)!=HM1_MAGIC||
    !cn_epoch_equal(b+40,g_cn_epoch)||!cn_equal(b+32,p->epoch,8)||!(p->epoch[0]|p->epoch[1])||!cn_source(p,r))goto reject;
 for(j=84;j<HM1_BYTES;j++)if(b[j])goto reject;
 seq=rd32le(b+48);flags=rd32le(b+72);ms=rd32le(b+76);route=rd32le(b+80);
 if(!seq||flags>3||ms>10000||route>3||(!(flags&1)&&ms)||((flags&2)&&(!(flags&1)||ms||route)))goto reject;
 hm1_capture(&self);if(!hm1_current(&self)||self.host_id!=rd32le(b+68))goto reject;
 q=&g_hm1_remote[i];
 /* Independent sequence space; old/duplicate packets cannot refresh expiry. */
 if(q->seq&&((DWORD)(seq-q->seq)==0||(DWORD)(seq-q->seq)>0x7fffffffUL))goto reject;
 q->valid=1;q->seq=seq;q->host_id=self.host_id;q->is_host=(flags>>1)&1;q->measured=flags&1;q->ms=ms;q->route=route;q->received=pGetTickCount();return;
 reject:g_cn_rejected++;
}
static void hm1_pump(DWORD now){
 HM1_SAMPLE s;BYTE b[HM1_BYTES];DWORD i,seq;
 if(g_hm1_started&&(DWORD)(now-g_hm1_sent)<2000)return;
 g_hm1_started=1;g_hm1_sent=now;hm1_capture(&s);if(!hm1_current(&s))return;
 seq=++g_hm1_sequence;if(!seq)seq=++g_hm1_sequence;
 for(i=0;i<16;i++)if(g_cn_peers[i].used&&(g_cn_peers[i].epoch[0]|g_cn_peers[i].epoch[1])){
  cn_packet(b,22,&g_cn_peers[i],seq,0,0,0,g_cn_peers[i].epoch);mem_zero(b+64,32);
  wr32le(b+64,HM1_MAGIC);wr32le(b+68,s.host_id);wr32le(b+72,s.measured|(s.is_host<<1));wr32le(b+76,s.ms);wr32le(b+80,s.route);
  cn_emit(&g_cn_peers[i],b,HM1_BYTES);
 }
}
static DWORD hm1_probe_address(DWORD i){
 static const void*p[]={hm1_capture,hm1_row,hm1_pump,hm1_accept,hm1_clear,hm1_reset,&g_hm1_remote,&g_hm1_started,&g_hm1_sent,&g_hm1_sequence,&g_hm1_warm};
 return i<11?(DWORD)(ULONG_PTR)p[i]:i==11?sizeof(HM1_SAMPLE):i==12?sizeof(HM1_REMOTE):0;
}
