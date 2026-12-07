/* JIP3 native channel observations. No pacing, queue, ACK, timeout or FPS
 * changes. All native values are copied at a live hook/caller; the reporter
 * never dereferences a cached native pointer. Before-window bitmap ACKs can
 * be harmless repetitions: only exact recent overflow-ID matches are marked.
 */
#define JIP3_SLOTS 32
#define JIP3_CACHE 64
#define JIP3_EVENTS 32
#define JIP3_SNAP 23
typedef struct {DWORD lo,hi,valid,matched;} JIP3_ID;
typedef struct {
 DWORD conduit,generation,disconnected,identity[4],counts[8],snap[JIP3_SNAP];
 JIP3_ID overflow[JIP3_CACHE];
} JIP3_SLOT;
typedef struct {DWORD conduit,generation,disconnected,identity[4],counts[8],snap[JIP3_SNAP];} JIP3_COPY;
/* Event fields: seq,tick,kind,conduit,generation,reason,idlo,idhi,nextlo,
 * nexthi,oldestlo,oldesthi,native_nowlo,native_nowhi,sentlo,senthi. */
typedef struct {DWORD v[16];} JIP3_EVENT;
static JIP3_SLOT g_jip3_slots[JIP3_SLOTS];
static JIP3_COPY g_jip3_report[JIP3_SLOTS];
static JIP3_EVENT g_jip3_events[JIP3_EVENTS],g_jip3_event_report[JIP3_EVENTS];
static volatile DWORD g_jip3_lock,g_jip3_report_lock;
/* attempted captures, contended captures, no-free-slot captures, ring drops,
 * live pipe observations, throttled pipe observations. */
static volatile DWORD g_jip3_totals[6];
static DWORD g_jip3_event_count,g_jip3_sequence,g_jip3_generation;
static DWORD g_jip3_started,g_jip3_tick,g_jip3_attempted,g_jip3_installed,g_jip3_error;
static DWORD g_jip3_cont[2];
static DWORD jip3_u32(DWORD p,DWORD n){return *(DWORD*)(ULONG_PTR)(p+n);}
static DWORD jip3_now(void){return pGetTickCount?pGetTickCount():0;}

/* Both callers have a live native conduit. A slot is a pointer + observed
 * identity/packet-counter generation, not a guaranteed connection-lifetime ID.
 * Identity changes or a backwards native next-packet counter clear the cache.
 * Same-identity reuse without an observed rewind remains explicitly unknown. */
static JIP3_SLOT *jip3_slot(DWORD c,DWORD now){
 DWORD i,empty=JIP3_SLOTS,id[4],lo,hi,reset=0;JIP3_SLOT*s=0;
 for(i=0;i<4;i++)id[i]=jip3_u32(c,0x154+4*i);
 lo=jip3_u32(c,0x608);hi=jip3_u32(c,0x60c);
 for(i=0;i<JIP3_SLOTS;i++){
  if(g_jip3_slots[i].conduit==c){s=&g_jip3_slots[i];break;}
  if(!g_jip3_slots[i].conduit&&empty==JIP3_SLOTS)empty=i;
 }
 if(!s){
  if(empty==JIP3_SLOTS){__atomic_fetch_add(&g_jip3_totals[2],1,__ATOMIC_RELAXED);return 0;}
  s=&g_jip3_slots[empty];reset=1;
 }else{
  for(i=0;i<4;i++)if(s->identity[i]!=id[i])reset=1;
  if(hi<s->snap[4]||(hi==s->snap[4]&&lo<s->snap[3]))reset=1;
 }
 if(reset){
  s->conduit=c;s->generation=++g_jip3_generation;s->disconnected=0;
  for(i=0;i<4;i++)s->identity[i]=id[i];
  for(i=0;i<8;i++)s->counts[i]=0;
  for(i=0;i<JIP3_SNAP;i++)s->snap[i]=0;
  for(i=0;i<JIP3_CACHE;i++){
   s->overflow[i].lo=0;s->overflow[i].hi=0;s->overflow[i].valid=0;s->overflow[i].matched=0;
  }
  /* Initialize the monotonic comparison before the first full snapshot. */
  s->snap[3]=lo;s->snap[4]=hi;
 }
 return s;
}
/* Copy only fields contained in the currently live conduit/embedded pipe.
 * No heap fragment dereference, native lock or VirtualQuery on this path. */
static void jip3_snapshot(JIP3_SLOT*s,DWORD c,DWORD now,DWORD source){
 DWORD head=jip3_u32(c,0x17b4),tail=jip3_u32(c,0x17b8);
 s->snap[0]=now;s->snap[1]=source;s->snap[2]=c+0x1768;
 s->snap[3]=jip3_u32(c,0x608);s->snap[4]=jip3_u32(c,0x60c);
 s->snap[5]=jip3_u32(c,0x610);s->snap[6]=jip3_u32(c,0x614);
 s->snap[7]=jip3_u32(c,0x1e0);s->snap[8]=jip3_u32(c,0x520);
 s->snap[9]=jip3_u32(c,0x540);s->snap[10]=jip3_u32(c,0x544);
 s->snap[11]=jip3_u32(c,0x1dc);s->snap[12]=jip3_u32(c,0x1738);s->snap[13]=jip3_u32(c,0x173c);
 s->snap[14]=jip3_u32(c,0x174);s->snap[15]=jip3_u32(c,0x170);
 s->snap[16]=head;s->snap[17]=tail;s->snap[18]=(head-tail)&0xfff;
 s->snap[19]=*(BYTE*)(ULONG_PTR)(c+0x1b8);s->snap[20]=*(BYTE*)(ULONG_PTR)(c+0x17c);
 s->snap[21]=*(BYTE*)(ULONG_PTR)(c+0x97f8);s->snap[22]=jip3_u32(c,0x1c0);
}
static void jip3_event(JIP3_SLOT*s,DWORD now,DWORD kind,DWORD reason,DWORD lo,DWORD hi,DWORD nlo,DWORD nhi,DWORD sentlo,DWORD senthi){
 JIP3_EVENT*e;DWORD seq=++g_jip3_sequence;
 if(g_jip3_event_count>=JIP3_EVENTS){__atomic_fetch_add(&g_jip3_totals[3],1,__ATOMIC_RELAXED);return;}
 e=&g_jip3_events[g_jip3_event_count++];
 e->v[0]=seq;e->v[1]=now;e->v[2]=kind;e->v[3]=s->conduit;e->v[4]=s->generation;e->v[5]=reason;
 e->v[6]=lo;e->v[7]=hi;e->v[8]=s->snap[3];e->v[9]=s->snap[4];e->v[10]=s->snap[5];e->v[11]=s->snap[6];
 e->v[12]=nlo;e->v[13]=nhi;e->v[14]=sentlo;e->v[15]=senthi;
}
/* r is PUSHAD followed by EFLAGS, native ESP=r+9. kind1: loss before
 * retirement; kind2: ONLY native unsigned ACK-low < oldest-low branch. */
static void CDECL jip3_capture(DWORD kind,const DWORD*r){
 DWORD c=r[1],now,reason=0,lo,hi,nlo=0,nhi=0,ts,matched=0;JIP3_SLOT*s;JIP3_ID*id;
 if((kind!=1&&kind!=2)||!c)return;
 __atomic_fetch_add(&g_jip3_totals[0],1,__ATOMIC_RELAXED);
 if(__atomic_exchange_n(&g_jip3_lock,1,__ATOMIC_ACQUIRE)){
  __atomic_fetch_add(&g_jip3_totals[1],1,__ATOMIC_RELAXED);return;
 }
 now=jip3_now();s=jip3_slot(c,now);if(!s)goto done;
 jip3_snapshot(s,c,now,kind);
 if(kind==1){
  /* These argument pointers are consumed by the native loss function. */
  nlo=jip3_u32(r[23],0);nhi=jip3_u32(r[23],4);
  lo=jip3_u32(r[24],0);hi=jip3_u32(r[24],4);reason=jip3_u32(r[25],0);
  if(reason<4)++s->counts[reason];else ++s->counts[7];
  if(reason==3)s->disconnected=1;
  if(reason==2){id=&s->overflow[lo&(JIP3_CACHE-1)];id->lo=lo;id->hi=hi;id->valid=1;id->matched=0;}
  ts=c+0x6a0+8*(lo&127);
  jip3_event(s,now,1,reason,lo,hi,nlo,nhi,jip3_u32(ts,0),jip3_u32(ts,4));
 }else{
  lo=r[7];hi=r[5];++s->counts[4];
  id=&s->overflow[lo&(JIP3_CACHE-1)];
  if(id->valid&&id->lo==lo&&id->hi==hi){
   ++s->counts[5];
   if(!id->matched){id->matched=1;++s->counts[6];matched=1;}
  }
  if(matched)jip3_event(s,now,2,2,lo,hi,0,0,0,0);
 }
 done:__atomic_store_n(&g_jip3_lock,0,__ATOMIC_RELEASE);
}
/* Integration entrypoint for another fully preserving hook with a live
 * native pipe. Healthy channels are sampled at most once/sec here. */
static void jip3_note_pipe(DWORD pipe){
 DWORD c,now;JIP3_SLOT*s;
 if(!pipe)return;c=jip3_u32(pipe,0x8078);
 if(!c||pipe!=c+0x1768||jip3_u32(c,0)!=g_fov_base+0xb392a8)return;
 __atomic_fetch_add(&g_jip3_totals[4],1,__ATOMIC_RELAXED);
 if(__atomic_exchange_n(&g_jip3_lock,1,__ATOMIC_ACQUIRE)){
  __atomic_fetch_add(&g_jip3_totals[1],1,__ATOMIC_RELAXED);return;
 }
 now=jip3_now();s=jip3_slot(c,now);
 if(s){
  if(s->snap[1]&&(DWORD)(now-s->snap[0])<1000)__atomic_fetch_add(&g_jip3_totals[5],1,__ATOMIC_RELAXED);
  else jip3_snapshot(s,c,now,3);
 }
 __atomic_store_n(&g_jip3_lock,0,__ATOMIC_RELEASE);
}

__declspec(naked) static void jip3_loss_wrap(void){__asm{
 _emit 0x0f
 _emit 0x1f
 _emit 0x40
 _emit 0x31
 pushfd
 pushad
 mov ebx,esp
 sub esp,220h
 and esp,0fffffff0h
 fxsave [esp]
 mov eax,fs:[34h]
 mov [esp+200h],eax
 mov dword ptr [esp+204h],1f80h
 ldmxcsr [esp+204h]
 fninit
 cld
 push ebx
 push 1
 call jip3_capture
 add esp,8
 mov eax,[esp+200h]
 mov fs:[34h],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 mov eax,[esi+1d0h]
 jmp dword ptr [g_jip3_cont]
}}
__declspec(naked) static void jip3_ack_wrap(void){__asm{
 _emit 0x0f
 _emit 0x1f
 _emit 0x40
 _emit 0x32
 /* Exact displaced instruction first. Ordinary in-window ACKs incur no
  * observer, FX save, registry lookup, API call or diagnostic memory write. */
 cmp eax,[esi+610h]
 jb old_bitmap_ack
 jmp dword ptr [g_jip3_cont+4]
 old_bitmap_ack:
 pushfd
 pushad
 mov ebx,esp
 sub esp,220h
 and esp,0fffffff0h
 fxsave [esp]
 mov eax,fs:[34h]
 mov [esp+200h],eax
 mov dword ptr [esp+204h],1f80h
 ldmxcsr [esp+204h]
 fninit
 cld
 push ebx
 push 2
 call jip3_capture
 add esp,8
 mov eax,[esp+200h]
 mov fs:[34h],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 /* Restored flags are the original CMP result used by native JB. */
 jmp dword ptr [g_jip3_cont+4]
}}
typedef struct {DWORD rva,len;const void*wrap;} JIP3_HOOK;
static const JIP3_HOOK g_jip3_hooks[2]={{0x26cb79,6,jip3_loss_wrap},{0x2702a7,6,jip3_ack_wrap}};
static int jip3_signatures(void){
 static const BYTE start[]={0x6a,0xff,0x68};
 static const BYTE prologue1[]={0x64,0xa1,0,0,0,0,0x50,0x83,0xec,0x14,0x53,0x55,0x56,0x57,0xa1};
 static const BYTE prologue2[]={0x33,0xc4,0x50,0x8d,0x44,0x24,0x28,0x64,0xa3,0,0,0,0,0x8b,0xf1};
 static const BYTE loss[]={0x8b,0x86,0xd0,1,0,0,0x8b,0x8e,0xd4,1,0,0,0x33,0xed,0x3b,0xc5,0xc6,0x44,0x24,0x17,0};
 static const BYTE ack[]={0x3b,0x86,0x10,6,0,0,0x72,0x2b,0x3b,0x96,0x0c,6,0,0,0x77,0x23,0x72,8,0x3b,0x86,8,6,0,0,0x73,0x19,0x83,0xe0,0x7f};
 static const BYTE ack_before[]={0x89,0x54,0x24,0x64,0x74,0x33};
 if(!g_fov_base)return 0;
 return guide72_signature(g_fov_base+0x26cb50,start,sizeof(start))&&
  mp1_read(g_fov_base+0x26cb53,0)==g_fov_base+0xa46208&&
  guide72_signature(g_fov_base+0x26cb57,prologue1,sizeof(prologue1))&&
  mp1_read(g_fov_base+0x26cb66,0)==g_fov_base+0xd06d90&&
  guide72_signature(g_fov_base+0x26cb6a,prologue2,sizeof(prologue2))&&
  guide72_signature(g_fov_base+0x26cb79,loss,sizeof(loss))&&
  guide72_signature(g_fov_base+0x2702a1,ack_before,sizeof(ack_before))&&
  guide72_signature(g_fov_base+0x2702a7,ack,sizeof(ack));
}
static int jip3_install_hooks(void){
 BYTE saved[2][6],patch[6];DWORD prot[2],old,tmp,i,j,a,mask=0;int ok;
 if(g_jip3_attempted)return g_jip3_installed==3&&!g_jip3_error;
 g_jip3_attempted=1;
 if(!pVirtualProtect||!g_guide72_flush||!jip3_signatures()){g_jip3_error=1;return 0;}
 for(i=0;i<2;i++){
  a=g_fov_base+g_jip3_hooks[i].rva;g_jip3_cont[i]=a+6;
  for(j=0;j<6;j++)saved[i][j]=((BYTE*)(ULONG_PTR)a)[j];
 }
 for(i=0;i<2;i++){
  a=g_fov_base+g_jip3_hooks[i].rva;patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)g_jip3_hooks[i].wrap-(a+5);patch[5]=0x90;
  if(!pVirtualProtect((void*)(ULONG_PTR)a,6,0x40,&old)){g_jip3_error=2;break;}
  prot[i]=old;for(j=0;j<6;j++)((BYTE*)(ULONG_PTR)a)[j]=patch[j];mask|=1UL<<i;
  ok=g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffff,(void*)(ULONG_PTR)a,6);
  if(!pVirtualProtect((void*)(ULONG_PTR)a,6,old,&tmp))ok=0;
  if(!ok){g_jip3_error=3;break;}
 }
 if(mask!=3||g_jip3_error)for(i=0;i<2;i++)if(mask&(1UL<<i)){
  a=g_fov_base+g_jip3_hooks[i].rva;
  if(!pVirtualProtect((void*)(ULONG_PTR)a,6,0x40,&old)){g_jip3_error=4;continue;}
  for(j=0;j<6;j++)((BYTE*)(ULONG_PTR)a)[j]=saved[i][j];
  ok=g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffff,(void*)(ULONG_PTR)a,6);
  if(!pVirtualProtect((void*)(ULONG_PTR)a,6,prot[i],&tmp))ok=0;
  if(ok)mask&=~(1UL<<i);else g_jip3_error=4;
 }
 g_jip3_installed=mask;return mask==3&&!g_jip3_error;
}
static void jip3_install(void){
 char line[180],*p;int ok=jip3_install_hooks();p=m109_cat(line,ok?"JIP3 READY":"JIP3 INSTALL_FAILED");
 cj1_field(&p," hooks=",g_jip3_installed);cj1_field(&p," error=",g_jip3_error);*p=0;m109_atomic_line(line);
}
static void jip3_observe(DWORD now){
 static const char*sn[JIP3_SNAP]={" sample_tick="," source="," pipe="," next_lo="," next_hi="," oldest_lo="," oldest_hi="," pace_mode="," interval_ms="," due_lo="," due_hi="," packet_budget="," cumulative_lo="," cumulative_hi="," stopped="," state="," head="," tail="," used="," send_pending="," handshake_pending="," active="," last_send_lo="};
 static const char*cn[8]={" timeout="," subsequent_acks="," window_overflow="," disconnect="," bitmap_before_window="," overflow_ack_matches="," overflow_ack_unique="," unknown_reason="};
 static const char*en[16]={" seq="," tick="," kind="," conduit="," generation="," reason="," id_lo="," id_hi="," next_lo="," next_hi="," oldest_lo="," oldest_hi="," native_now_lo="," native_now_hi="," sent_lo="," sent_hi="};
 static const char*tn[6]={" captures="," contention_drops="," slot_drops="," event_drops="," pipe_calls="," pipe_throttled="};
 DWORD i,j,n,t[6];char line[1400],*p;JIP3_SLOT*s;JIP3_COPY*d;
 if(!g_jip3_attempted||__atomic_exchange_n(&g_jip3_report_lock,1,__ATOMIC_ACQUIRE))return;
 if(g_jip3_started&&(DWORD)(now-g_jip3_tick)<1000)goto done;
 if(__atomic_exchange_n(&g_jip3_lock,1,__ATOMIC_ACQUIRE))goto done;
 g_jip3_started=1;g_jip3_tick=now;n=g_jip3_event_count;
 for(i=0;i<n;i++)for(j=0;j<16;j++)g_jip3_event_report[i].v[j]=g_jip3_events[i].v[j];
 g_jip3_event_count=0;
 for(i=0;i<JIP3_SLOTS;i++){
  s=&g_jip3_slots[i];d=&g_jip3_report[i];d->conduit=s->conduit;d->generation=s->generation;d->disconnected=s->disconnected;
  for(j=0;j<4;j++)d->identity[j]=s->identity[j];
  for(j=0;j<8;j++)d->counts[j]=s->counts[j];
  for(j=0;j<JIP3_SNAP;j++)d->snap[j]=s->snap[j];
 }
 __atomic_store_n(&g_jip3_lock,0,__ATOMIC_RELEASE);
 for(i=0;i<6;i++)t[i]=__atomic_load_n(&g_jip3_totals[i],__ATOMIC_RELAXED);
 for(i=0;i<n;i++){
  p=m109_cat(line,"JIP3 EVENT");for(j=0;j<16;j++)cj1_field(&p,en[j],g_jip3_event_report[i].v[j]);*p=0;m109_atomic_line(line);
 }
 for(i=0;i<JIP3_SLOTS;i++)if(g_jip3_report[i].conduit){
  d=&g_jip3_report[i];p=m109_cat(line,"JIP3 CHANNEL");cj1_field(&p," tick=",now);cj1_field(&p," conduit=",d->conduit);
  cj1_field(&p," generation=",d->generation);cj1_field(&p," disconnect_seen=",d->disconnected);cj1_field(&p," sample_age_ms=",now-d->snap[0]);
  /* Native identity words are equality-only generation guards; never log
   * their contents or assume that undocumented fields are safe identifiers. */
  for(j=0;j<JIP3_SNAP;j++)cj1_field(&p,sn[j],d->snap[j]);for(j=0;j<8;j++)cj1_field(&p,cn[j],d->counts[j]);
  *p=0;m109_atomic_line(line);
 }
 p=m109_cat(line,"JIP3 TOTAL");cj1_field(&p," tick=",now);cj1_field(&p," hooks=",g_jip3_installed);
 for(i=0;i<6;i++)cj1_field(&p,tn[i],t[i]);*p=0;m109_atomic_line(line);
 done:__atomic_store_n(&g_jip3_report_lock,0,__ATOMIC_RELEASE);
}
/* Test-only export wrapper can forward to this helper. Descriptor rows are
 * {RVA,length,wrapper}; their layout is three DWORDs on the 32-bit target. */
static DWORD jip3_probe_address(DWORD i){
 static const void*p[]={jip3_install_hooks,jip3_signatures,jip3_capture,jip3_observe,jip3_note_pipe,
  &g_fov_base,&g_jip3_attempted,&g_jip3_installed,&g_jip3_error,&g_jip3_slots,&g_jip3_lock,
  &g_jip3_totals,&g_jip3_events,&g_jip3_event_count,&g_jip3_sequence,&g_jip3_generation,
  &g_jip3_started,&g_jip3_tick,&g_jip3_report_lock,&g_jip3_cont,&g_jip3_hooks,
  jip3_loss_wrap,jip3_ack_wrap,&pGetTickCount,&pVirtualProtect,&g_guide72_flush,&pVirtualQuery,m109_atomic_line};
 if(i<28)return(DWORD)(ULONG_PTR)p[i];
 if(i==28)return sizeof(JIP3_SLOT);if(i==29)return sizeof(JIP3_EVENT);
 if(i==30)return JIP3_SLOTS;if(i==31)return JIP3_CACHE;if(i==32)return JIP3_EVENTS;if(i==33)return 2;
 return 0;
}
