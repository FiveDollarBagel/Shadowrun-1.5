/* DSP1: exported XLive callback cadence is a proxy, NOT native simulation
 * ticks. A headless title may not call either export. Zero calls never proves
 * a stall. Heartbeat wake delay includes its own work plus OS scheduling.
 * Only the existing heartbeat worker prints these five-second summaries.
 */
typedef struct {DWORD seen,last,calls,max_gap,ge50,ge100,ge250;} DSP_CALLBACK;
static DSP_CALLBACK g_dsp_cb[2];
static volatile DWORD g_dsp_cb_lock,g_dsp_cb_skips;
static DWORD g_dsp_started,g_dsp_report,g_dsp_worker_last,g_dsp_worker_max;
typedef void (STDCALL *DSP_TIME)(DWORD*);
static DSP_TIME g_dsp_clock;
static void dsp1_observe(DWORD kind,DWORD now){
 DSP_CALLBACK *s;DWORD gap;
 if(kind>1)return;
 if(__sync_lock_test_and_set(&g_dsp_cb_lock,1)){__sync_fetch_and_add(&g_dsp_cb_skips,1);return;}
 s=&g_dsp_cb[kind];
 if(s->seen){gap=now-s->last;if(gap>s->max_gap)s->max_gap=gap;
  if(gap>=50)s->ge50++;if(gap>=100)s->ge100++;if(gap>=250)s->ge250++;
 }
 s->seen=1;s->last=now;s->calls++;
 __sync_lock_release(&g_dsp_cb_lock);
}
static char *dsp1_dec(char *p,const char *key,DWORD n){char b[16];u32dec(b,n);p=m109_cat(p,key);return m109_cat(p,b);}
static DWORD dsp1_take(volatile DWORD *p){return __sync_lock_test_and_set(p,0);}
static void dsp1_flush(void){
 DWORD now,elapsed,gap,i,utc[2]={0,0},v[DSP_COUNTERS],calls,bytes,ms,maximum,failed;
 DSP_CALLBACK snap[2];char line[850],*p;HMODULE k;
 if(!pGetTickCount||!g_dedicated_advert_active)return;
 now=pGetTickCount();
 if(!g_dsp_started){
  if(__sync_lock_test_and_set(&g_dsp_cb_lock,1))return;
  for(i=0;i<2;i++)g_dsp_cb[i].calls=g_dsp_cb[i].max_gap=g_dsp_cb[i].ge50=g_dsp_cb[i].ge100=g_dsp_cb[i].ge250=0;
  __sync_lock_release(&g_dsp_cb_lock);
  for(i=0;i<DSP_COUNTERS;i++)dsp1_take(&g_dsp_count[i]);
  dsp1_take(&g_dsp_log_calls);dsp1_take(&g_dsp_log_bytes);dsp1_take(&g_dsp_log_ms);dsp1_take(&g_dsp_log_max);dsp1_take(&g_dsp_log_fail);
  g_dsp_started=1;g_dsp_report=g_dsp_worker_last=now;
  k=find_module("kernel32.dll");if(k&&pGetProcAddress)g_dsp_clock=(DSP_TIME)pGetProcAddress(k,"GetSystemTimeAsFileTime");
  if(g_dsp_clock)g_dsp_clock(utc);
  p=m109_cat(line,"DSP1 START build=DSP1 base=DSG6 quiet=1");p=dsp1_dec(p," tick_ms=",now);
  p=m109_cat(p," utc_hi=");p=m109_hex(p,utc[1]);p=m109_cat(p," utc_lo=");p=m109_hex(p,utc[0]);
  p=dsp1_dec(p," utc_valid=",g_dsp_clock?1:0);p=dsp1_dec(p," pid=",pGetCurrentProcessId?pGetCurrentProcessId():0);*p=0;m109_atomic_line(line);
  m109_atomic_line("DSP1 FORMAT callback cadence is not simulation tick rate; zero callbacks may be normal headless operation; log_ms is summed coarse wall time, not CPU; skipped observations are not dropped packets; counters are per window except skips_total and age_ms");
  return;
 }
 gap=now-g_dsp_worker_last;g_dsp_worker_last=now;if(gap>g_dsp_worker_max)g_dsp_worker_max=gap;
 elapsed=now-g_dsp_report;if(elapsed<5000)return;
 /* If a callback is writing, postpone the whole report; never block it. */
 if(__sync_lock_test_and_set(&g_dsp_cb_lock,1))return;
 for(i=0;i<2;i++){snap[i]=g_dsp_cb[i];g_dsp_cb[i].calls=g_dsp_cb[i].max_gap=g_dsp_cb[i].ge50=g_dsp_cb[i].ge100=g_dsp_cb[i].ge250=0;}
 __sync_lock_release(&g_dsp_cb_lock);
 for(i=0;i<DSP_COUNTERS;i++)v[i]=dsp1_take(&g_dsp_count[i]);
 calls=dsp1_take(&g_dsp_log_calls);bytes=dsp1_take(&g_dsp_log_bytes);ms=dsp1_take(&g_dsp_log_ms);
 maximum=dsp1_take(&g_dsp_log_max);failed=dsp1_take(&g_dsp_log_fail);
 p=m109_cat(line,"DSP1 WINDOW");p=dsp1_dec(p," tick_ms=",now);p=dsp1_dec(p," elapsed_ms=",elapsed);
 if(g_dsp_clock)g_dsp_clock(utc);
 p=m109_cat(p," utc_hi=");p=m109_hex(p,utc[1]);p=m109_cat(p," utc_lo=");p=m109_hex(p,utc[0]);p=dsp1_dec(p," utc_valid=",g_dsp_clock?1:0);
 p=dsp1_dec(p," worker_max_interval_ms=",g_dsp_worker_max);p=dsp1_dec(p," log_calls=",calls);
 p=dsp1_dec(p," log_bytes=",bytes);p=dsp1_dec(p," log_ms=",ms);p=dsp1_dec(p," log_max_ms=",maximum);p=dsp1_dec(p," log_fail=",failed);
 p=dsp1_dec(p," qos=",v[DSP_QOS]);p=dsp1_dec(p," properties=",v[DSP_PROP]);p=dsp1_dec(p," adverts=",v[DSP_ADVERT]);
 p=dsp1_dec(p," registers=",v[DSP_REGISTER]);p=dsp1_dec(p," register_fail=",v[DSP_REGISTER_FAIL]);p=dsp1_dec(p," register_no_socket=",v[DSP_NO_SOCKET]);
 p=dsp1_dec(p," meta_same=",v[DSP_META_SAME]);p=dsp1_dec(p," meta_change=",v[DSP_META_CHANGE]);p=dsp1_dec(p," meta_unknown=",v[DSP_META_UNKNOWN]);
 p=dsp1_dec(p," service_queries=",v[DSP_SERVICE]);p=dsp1_dec(p," filled_public=",g_dedicated_filled_public);
 p=dsp1_dec(p," filled_private=",g_dedicated_filled_private);p=dsp1_dec(p," combo_valid=",g_srd_live_combo_valid);p=dsp1_dec(p," combo=",g_srd_live_combo_id);
 p=m109_cat(p," sid0=");p=m109_hex(p,rd32le(g_dedicated_locator_kid.ab));p=m109_cat(p," sid1=");p=m109_hex(p,rd32le(g_dedicated_locator_kid.ab+4));
 p=dsp1_dec(p," callback_skips_total=",g_dsp_cb_skips);*p=0;m109_atomic_line(line);
 for(i=0;i<2;i++){
  p=m109_cat(line,i?"DSP1 CALLBACK name=XLiveRender":"DSP1 CALLBACK name=XLiveInput");p=dsp1_dec(p," tick_ms=",now);
  p=dsp1_dec(p," calls=",snap[i].calls);p=dsp1_dec(p," seen=",snap[i].seen);p=dsp1_dec(p," age_ms=",snap[i].seen?now-snap[i].last:0);
  p=dsp1_dec(p," max_gap_ms=",snap[i].max_gap);p=dsp1_dec(p," gaps_ge50=",snap[i].ge50);p=dsp1_dec(p," gaps_ge100=",snap[i].ge100);p=dsp1_dec(p," gaps_ge250=",snap[i].ge250);*p=0;m109_atomic_line(line);
 }
 g_dsp_report=now;g_dsp_worker_max=0;
}
