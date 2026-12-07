/* Render-thread summaries. No Match Info window dependency. RTT samples
 * reuse existing native/server and chat-challenge measurements; no probes. */
static void nd1_dec(char **p,const char *key,DWORD value){char n[16];*p=m109_cat(*p,key);u32dec(n,value);*p=m109_cat(*p,n);}
static DWORD nd1_sid(const BYTE *sid){DWORD i,h=2166136261UL;for(i=0;i<8;i++){h^=sid[i];h*=16777619UL;}return h;}
static DWORD nd1_route_kind(DWORD ip,DWORD port){SOCKADDR_IN a;if(!ip||!port)return 0;mem_zero(&a,sizeof(a));a.sin_family=AF_INET;a.sin_addr.s_addr=ip;a.sin_port=(WORD)port;return sr176_is_relay_addr(&a,sizeof(a))?2:1;}
static void nd1_routes(void){DWORD i;C21_ROUTE r;char line[384],*p;const char *file,*q;
 for(i=0;i<64;i++){
  if(__sync_lock_test_and_set(&g_c21_lock,1))return;
  if(g_c21_head==g_c21_tail){c21_unlock();return;}
  r=g_c21_queue[g_c21_tail%64];g_c21_tail++;c21_unlock();
  file=r.file;for(q=file;q&&*q;q++)if(*q=='/'||*q=='\\')file=q+1;
  p=m109_cat(line,"ND1 ROUTE");nd1_dec(&p," tick_ms=",r.tick);cj1_field(&p," vip=",r.virt);
  nd1_dec(&p," old_route=",nd1_route_kind(r.oldip,r.oldport));nd1_dec(&p," new_route=",nd1_route_kind(r.newip,r.newport));
  cj1_field(&p," session_hash=",r.kidvalid?nd1_sid(r.kid):0);
  p=m109_cat(p," source=");p=m109_cat(p,file);nd1_dec(&p," line=",r.line);*p=0;m109_atomic_line(line);
 }
}
static void nd1_frame(DWORD now){
 DWORD i,gap,elapsed,full,errors,error,dropped,peers=0,ms=0,route=0,vip=0,valid;
 static ND1_ROW copy[ND1_ROWS];MI_SERVER_PING server;SR176_PEER peer;SOCKADDR_IN to;
 char line[896],*p;
 if(g_nd1_started){gap=now-g_nd1_frame_tick;if(gap>g_nd1_max_frame)g_nd1_max_frame=gap;if(gap>=250)g_nd1_frame_gaps++;}
 g_nd1_frame_tick=now;g_nd1_frame_count++;
 if(!g_nd1_started){
  typedef void (STDCALL *ND1_TIME)(DWORD*);ND1_TIME clock=0;DWORD utc[2]={0,0};HMODULE k;
  g_nd1_started=1;g_nd1_last_report=now;
  if(pGetProcAddress){k=find_module("kernel32.dll");if(k)clock=(ND1_TIME)pGetProcAddress(k,"GetSystemTimeAsFileTime");}
  if(clock)clock(utc);
  p=m109_cat(line,"ND1 START build=GU3 WD20=CJ1+wall20 trace=1");
  nd1_dec(&p," tick_ms=",now);cj1_field(&p," utc_filetime_hi=",utc[1]);cj1_field(&p," utc_filetime_lo=",utc[0]);
  nd1_dec(&p," pid=",pGetCurrentProcessId?pGetCurrentProcessId():0);*p=0;m109_atomic_line(line);
  m109_atomic_line("ND1 FORMAT route:0=unknown,1=direct,2=relay; tx=submissions,nonzero_includes_pending; rx=datagrams_before_admission; gaps_are_not_loss; server_RTT=local_to_dedicated; peer_RTT=local_to_peer; counters=window_except_explicit_total; no_payloads");
  return;
 }
 elapsed=now-g_nd1_last_report;if(elapsed<5000)return;
 if(!nd1_lock())return;
 for(i=0;i<ND1_ROWS;i++){
  copy[i]=g_nd1_rows[i];
  g_nd1_rows[i].rx=g_nd1_rows[i].rx_bytes=g_nd1_rows[i].tx=g_nd1_rows[i].tx_bytes=0;
  g_nd1_rows[i].tx_nonzero=g_nd1_rows[i].async_tx=g_nd1_rows[i].max_gap=0;
  g_nd1_rows[i].gap50=g_nd1_rows[i].gap100=g_nd1_rows[i].gap250=g_nd1_rows[i].gap1000=g_nd1_rows[i].control=0;
 }
 full=g_nd1_full;errors=g_nd1_errors;error=g_nd1_error;dropped=g_nd1_dropped;
 nd1_unlock();
 nd1_routes();
 /* ms_capture validates native signatures and locks its native snapshot. */
 ms_capture(&server);
 for(i=0;i<16;i++)if(g_cn_peers[i].used)peers++;
 p=m109_cat(line,"ND1 WINDOW");nd1_dec(&p," tick_ms=",now);nd1_dec(&p," elapsed_ms=",elapsed);
 nd1_dec(&p," frames=",g_nd1_frame_count);nd1_dec(&p," max_frame_ms=",g_nd1_max_frame);nd1_dec(&p," frames_ge250=",g_nd1_frame_gaps);
 nd1_dec(&p," session_active=",g_cn_active);cj1_field(&p," session_hash=",g_cn_active?nd1_sid(g_cn_sid):0);
 nd1_dec(&p," remote_peers=",peers);nd1_dec(&p," dedicated=",server.dedicated);
 nd1_dec(&p," server_rtt_valid=",server.measured);nd1_dec(&p," server_rtt_ms=",server.ms);nd1_dec(&p," server_route=",server.route);
 nd1_dec(&p," contention_total=",dropped);nd1_dec(&p," table_full_total=",full);
 nd1_dec(&p," route_dropped_total=",g_c21_dropped);
 nd1_dec(&p," truncated_total=",g_nd1_truncated);nd1_dec(&p," queried_errors_total=",errors);nd1_dec(&p," last_queried_error=",error);
 nd1_dec(&p," chat_expired_total=",g_cn_expired);nd1_dec(&p," chat_rejected_total=",g_cn_rejected);nd1_dec(&p," chat_overflow_total=",g_cn_overflow);
 *p=0;m109_atomic_line(line);
 for(i=0;i<ND1_ROWS;i++){
  ND1_ROW *r=&copy[i];if(!r->used||(!r->rx&&!r->tx&&!r->control&&(DWORD)(now-r->last)>30000))continue;
  p=m109_cat(line,"ND1 TRAFFIC");nd1_dec(&p," tick_ms=",now);cj1_field(&p," vip=",r->vip);nd1_dec(&p," route=",r->route);
  nd1_dec(&p," rx=",r->rx);nd1_dec(&p," rx_bytes=",r->rx_bytes);nd1_dec(&p," tx_submit=",r->tx);nd1_dec(&p," tx_requested_bytes=",r->tx_bytes);
  nd1_dec(&p," tx_nonzero=",r->tx_nonzero);nd1_dec(&p," tx_overlapped=",r->async_tx);nd1_dec(&p," rx_control=",r->control);
  nd1_dec(&p," rx_seen=",r->rx_seen);nd1_dec(&p," rx_age_ms=",r->rx_seen?now-r->last_rx:0);
  nd1_dec(&p," max_rx_gap_ms=",r->max_gap);nd1_dec(&p," gaps_ge50=",r->gap50);nd1_dec(&p," gaps_ge100=",r->gap100);
  nd1_dec(&p," gaps_ge250=",r->gap250);nd1_dec(&p," gaps_ge1000=",r->gap1000);*p=0;m109_atomic_line(line);
 }
 for(i=0;i<16;i++)if(g_cn_peers[i].used){
  ms=0;vip=0;route=0;valid=cn_peer_rtt(g_cn_peers[i].tag,0x53485255UL,&ms);
  /* cn_peer_rtt uses the XUID high word; obtain the exact current tag's
     roster form through the same value used by the existing Match Info UI. */
  if(cn_route(&g_cn_peers[i],&peer,&to)){vip=peer.virt_ip;cn_lan_out(vip,&to);route=sr176_is_relay_addr(&to,sizeof(to))?2:1;}
  p=m109_cat(line,"ND1 PEER");nd1_dec(&p," tick_ms=",now);cj1_field(&p," tag=",g_cn_peers[i].tag);cj1_field(&p," vip=",vip);
  nd1_dec(&p," route=",route);nd1_dec(&p," rtt_valid=",valid);nd1_dec(&p," rtt_ms=",ms);
  nd1_dec(&p," challenge_age_ms=",g_cn_timing[i].valid?now-g_cn_timing[i].updated:0xffffffffUL);*p=0;m109_atomic_line(line);
 }
 g_nd1_last_report=now;g_nd1_frame_count=g_nd1_max_frame=g_nd1_frame_gaps=0;
}
