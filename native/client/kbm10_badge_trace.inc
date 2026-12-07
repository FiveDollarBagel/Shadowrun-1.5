/* Bounded read-only capture for the still-unidentified legacy key badges.
 * Armed by a successfully rendered KBM row while F is open. Captures at most
 * 96 unique top-left native commands; never changes or hides those commands.
 * No file I/O on the render thread. No tracing in controller mode. */
#define KBM10_TRACE_MAX 96
static DWORD g_kbm10_trace_enabled=1,g_kbm10_trace_count,g_kbm10_trace_flushed,g_kbm10_trace_until;
typedef struct {DWORD type,texture,pos[4],uv[8],color[4],text[16],callers[8];} KBM10_BADGE;
static KBM10_BADGE g_kbm10_badges[KBM10_TRACE_MAX];
static void kbm10_trace_badge(DWORD cmd,DWORD *saved){
 KBM10_BADGE r;DWORD i,j,p,stack,view=g_kbm5_hide_view,type;float x,y,vx,vy,vw,vh;
 if(!g_kbm10_trace_enabled||g_kbm10_trace_count>=KBM10_TRACE_MAX||!view||
    !pGetCurrentThreadId||pGetCurrentThreadId()!=g_kbm5_thread||
    pGetTickCount()-g_kbm5_hide_tick>250||g_kbm5_gate!=7)return;
 if(!guide72_range(cmd,0xa0,0)||!guide72_range(view,0x48c,0)||!saved)return;
 type=kbm1_u32(cmd+0x8c);if(type!=1&&type!=3)return;
 if(kbm1_u32(cmd+0x94)!=kbm1_u32(view+0x468))return;
 x=kbm4_float(cmd);y=kbm4_float(cmd+4);vx=kbm4_float(view+0x46c);vy=kbm4_float(view+0x470);
 vw=kbm4_float(view+0x474);vh=kbm4_float(view+0x478);
 if(!kbm4_finite(x)||!kbm4_finite(y)||x<vx||x>vx+vw*.4f||y<vy||y>vy+vh*.4f)return;
 mem_zero(&r,sizeof(r));r.type=type;
 if(type==1){r.texture=kbm1_u32(cmd+0x80);for(i=0;i<8;++i)r.uv[i]=kbm1_u32(cmd+0x60+i*4);}
 else{
  r.texture=kbm1_u32(cmd+0x84);p=kbm1_u32(cmd+0x88);
  for(i=0;i<16&&guide72_range(p+i*2,2,0);++i){r.text[i]=*(WORD*)(ULONG_PTR)(p+i*2);if(!r.text[i])break;}
 }
 for(i=0;i<4;++i){r.pos[i]=kbm1_u32(cmd+i*4);r.color[i]=kbm1_u32(cmd+(type==1?0x20:0x10)+i*4);}
 stack=saved[3]+4; /* original ESP, after PUSHFD/PUSHAD */
 for(i=0,j=0;i<96&&j<8&&guide72_range(stack+i*4,4,0);++i){p=kbm1_u32(stack+i*4);if(kbm2_native_method(p))r.callers[j++]=p-g_kbm1_base;}
 if(!kbm1_try_lock())return;
 for(i=0;i<g_kbm10_trace_count;++i){KBM10_BADGE *old=&g_kbm10_badges[i];
  if(old->type!=r.type||old->texture!=r.texture)continue;
  for(j=0;j<8&&old->uv[j]==r.uv[j];++j){}if(j<8)continue;
  for(j=0;j<16&&old->text[j]==r.text[j];++j){}if(j==16){g_kbm1_lock=0;return;}
 }
 if(g_kbm10_trace_count<KBM10_TRACE_MAX)g_kbm10_badges[g_kbm10_trace_count++]=r;
 g_kbm1_lock=0;
}
static void kbm10_flush_badges(void){
 DWORD n=0,i;KBM10_BADGE r;char line[1000],*p;
 if(!g_kbm10_trace_enabled)return;
 while(n++<4){
  if(!kbm1_try_lock())return;
  if(g_kbm10_trace_flushed==g_kbm10_trace_count){g_kbm1_lock=0;return;}
  r=g_kbm10_badges[g_kbm10_trace_flushed++];g_kbm1_lock=0;
  p=m109_cat(line,"KBM10 BADGE_SOURCE");p=fire1_num(p," type=",r.type);p=jump1_hexfield(p," texture=",r.texture);
  p=m109_cat(p," xy=");for(i=0;i<4;++i){if(i)p=m109_cat(p,",");p=m109_hex(p,r.pos[i]);}
  p=m109_cat(p," uv=");for(i=0;i<8;++i){if(i)p=m109_cat(p,",");p=m109_hex(p,r.uv[i]);}
  p=m109_cat(p," rgba=");for(i=0;i<4;++i){if(i)p=m109_cat(p,",");p=m109_hex(p,r.color[i]);}
  p=m109_cat(p," utf16=");for(i=0;i<16&&r.text[i];++i){if(i)p=m109_cat(p,",");p=m109_hex(p,r.text[i]);}
  p=m109_cat(p," stack_rva=");for(i=0;i<8&&r.callers[i];++i){if(i)p=m109_cat(p,",");p=m109_hex(p,r.callers[i]);}
  *p=0;m109_atomic_line(line);
 }
}
