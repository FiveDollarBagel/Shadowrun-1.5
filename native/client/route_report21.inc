/* UI thread only. At most 128 route lines and 64 snapshots per process.
 * Counters are cumulative observations, not proof of packet delivery. */
static void c21_report(const MI_SERVER_PING*s,DWORD connection,DWORD host,DWORD endpoint,DWORD vip,DWORD routeip,DWORD routeport){
 if(SR_COMPACT_TRACE)return; /* ND1 drains continuously, including private games. */
 char line[512],num[16],*p;DWORD now=pGetTickCount?pGetTickCount():0,n=0;C21_ROUTE r;
 if(!g_remote_dedicated_active)return;
 while(n++<16&&g_c21_lines<128){
  c21_lock();if(g_c21_tail==g_c21_head){c21_unlock();break;}
  r=g_c21_queue[g_c21_tail%64];g_c21_tail++;c21_unlock();g_c21_lines++;
  const char*file=r.file,*q=file;while(q&&*q){if(*q=='/'||*q=='\\')file=q+1;q++;}
  p=m109_cat(line,"CI21 ROUTE tick=");p=m109_hex(p,r.tick);p=m109_cat(p," site=");p=m109_cat(p,file);
  p=m109_cat(p,":");u32dec(num,r.line);p=m109_cat(p,num);
  p=m109_cat(p," vip=");p=m109_hex(p,r.virt);p=m109_cat(p," old=");p=m109_hex(p,r.oldip);
  p=m109_cat(p,":");p=m109_hex(p,r.oldport);p=m109_cat(p," new=");p=m109_hex(p,r.newip);
  p=m109_cat(p,":");p=m109_hex(p,r.newport);p=m109_cat(p," kidValid=");p=m109_hex(p,r.kidvalid);
  p=m109_cat(p," sid0=");p=m109_hex(p,rd32le(r.kid));p=m109_cat(p," sid1=");p=m109_hex(p,rd32le(r.kid+4));*p=0;m109_atomic_line(line);
 }
 if(g_c21_reports>=64||(g_c21_reports&&(DWORD)(now-g_c21_tick)<5000))return;
 g_c21_tick=now;g_c21_reports++;
 p=m109_cat(line,"CI21 VIEW tick=");p=m109_hex(p,now);
 p=m109_cat(p," dedicated=");p=m109_hex(p,s->dedicated);p=m109_cat(p," measured=");p=m109_hex(p,s->measured);
 p=m109_cat(p," ms=");p=m109_hex(p,s->ms);p=m109_cat(p," route=");p=m109_hex(p,s->route);
 p=m109_cat(p," connection=");p=m109_hex(p,connection);p=m109_cat(p," host=");p=m109_hex(p,host);
 p=m109_cat(p," endpoint=");p=m109_hex(p,endpoint);p=m109_cat(p," nativeVip=");p=m109_hex(p,vip);
 p=m109_cat(p," physical=");p=m109_hex(p,routeip);p=m109_cat(p,":");p=m109_hex(p,routeport);
 p=m109_cat(p," candidateVip=");p=m109_hex(p,g_auto_relay_virt_ip);
 p=m109_cat(p," directSeen=");p=m109_hex(p,g_auto_relay_inbound_seen);p=m109_cat(p," fallback=");p=m109_hex(p,g_auto_relay_fallback);
 p=m109_cat(p," queuedDrops=");p=m109_hex(p,g_c21_dropped);*p=0;m109_atomic_line(line);
 dj15_summary();
}
