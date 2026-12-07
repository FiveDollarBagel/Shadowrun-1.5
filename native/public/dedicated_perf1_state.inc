/* DSP1 diagnostics only: no locks are waited on and no packet payloads kept. */
enum { DSP_QOS, DSP_PROP, DSP_ADVERT, DSP_REGISTER, DSP_REGISTER_FAIL,
       DSP_META_SAME, DSP_META_CHANGE, DSP_META_UNKNOWN, DSP_SERVICE,
       DSP_NO_SOCKET, DSP_COUNTERS };
static volatile DWORD g_dsp_count[DSP_COUNTERS];
static volatile DWORD g_dsp_log_calls,g_dsp_log_bytes,g_dsp_log_ms,g_dsp_log_max,g_dsp_log_fail;
static void dsp1_count(DWORD i){__sync_fetch_and_add(&g_dsp_count[i],1);}
static void dsp1_max(volatile DWORD *p,DWORD v){
 DWORD old=*p,i;for(i=0;i<4&&old<v;i++){DWORD got=__sync_val_compare_and_swap(p,old,v);if(got==old)return;old=got;}
}
static void dsp1_log_note(DWORD begin,DWORD bytes,DWORD failed){
 DWORD dt=pGetTickCount?pGetTickCount()-begin:0;
 __sync_fetch_and_add(&g_dsp_log_calls,1);__sync_fetch_and_add(&g_dsp_log_bytes,bytes);
 __sync_fetch_and_add(&g_dsp_log_ms,dt);dsp1_max(&g_dsp_log_max,dt);
 if(failed)__sync_fetch_and_add(&g_dsp_log_fail,1);
}
static void dsp1_observe(DWORD kind,DWORD now);
static void dsp1_flush(void);
