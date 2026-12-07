/* JIP4: pace only native mode-zero data eligibility before packet allocation.
 * Native 66F2BE receives canonical AL=0/1; an already pending send branched
 * away at 66F2BC, and nonzero bandwidth modes branched away at 66F23D.
 * No receive/ACK processing, queue, packet ID, timeout or native mode writes.
 * Normal outgoing packets carry piggybacked ACKs: those share this cadence.
 * Handshake/control (+17C), existing send requests (+1B8), idle heartbeat,
 * reconnect and the native 63/128 safety guards retain their original paths.
 *
 * +1DC is the native packet-frequency target: constructor 66C6FD sets 30;
 * owner 64B712/64B7C2/64B8CB copies +E84 (constructor 647C7B also 30).
 * 66B419..66B48E divides bandwidth by +1DC to choose packet bits; 66B4ED..
 * 66B51C then computes interval_ms=1000*packet_bits/bandwidth. Only the
 * validated value 30 is accepted here; unsupported values pass through.
 */
#define JIP4_SLOTS 32
#define JIP4_TOTALS 11
typedef struct {
 DWORD conduit,generation,identity[4],next_lo,next_hi,native_tick;LONG phase;
 DWORD allowed,held,resets,missed,last_send_lo,last_send_hi;
} JIP4_SLOT;
static JIP4_SLOT g_jip4_slots[JIP4_SLOTS],g_jip4_report[JIP4_SLOTS];
static DWORD g_jip4_report_generation[JIP4_SLOTS],g_jip4_report_allowed[JIP4_SLOTS],g_jip4_report_held[JIP4_SLOTS];
static volatile DWORD g_jip4_lock,g_jip4_report_lock,g_jip4_totals[JIP4_TOTALS];
/* totals: offered, allowed, held, resets, clock_resets, reclaimed, table_full,
 * lock_busy, unsupported, control_bypass, pending_bypass. */
static DWORD g_jip4_generation,g_jip4_attempted,g_jip4_installed,g_jip4_error;
static DWORD g_jip4_cont,g_jip4_started,g_jip4_report_tick;
static DWORD jip4_word(DWORD c,DWORD off){return *(DWORD*)(ULONG_PTR)(c+off);}
static void jip4_count(DWORD n){__atomic_fetch_add(&g_jip4_totals[n],1,__ATOMIC_RELAXED);}

/* The hook owns a currently live conduit; cached pointers are equality keys
 * only and are NEVER dereferenced by this table or by the reporter. Identity
 * changes, observed sequence rewind or backwards clock reset the cadence.
 * Same-address/same-identity reuse without a visible rewind remains unknown;
 * it can at most inherit a remaining <34-ms eligibility delay.
 *
 * phase is signed fractional credit, in thousandths of a packet, within
 * [-30,969]. A 30-unit (1-ms) tolerance accounts for integer clock rounding:
 * frames at floor-ms 0,33,66,100 retain 30-Hz cadence rather than aliasing.
 * An early grant retains negative debt. Each call grants at most one packet
 * and discards additional whole credits after a stall. After a grant phase
 * is strictly below the 970-unit eligibility threshold, so repeated calls
 * in the same millisecond cannot catch up a burst. Unsigned subtraction
 * handles DWORD wrap; a backwards/reset clock permits a fresh first grant.
 * No GetTickCount call/domain mixing, allocation, native lock or native write.
 */
static DWORD CDECL np4_eligible(DWORD c,DWORD now,DWORD offered){
 DWORD i,j,empty=JIP4_SLOTS,stale=JIP4_SLOTS,oldest_age=0,age,id[4],lo,hi,reset=0,elapsed,answer;LONG credit;
 JIP4_SLOT*s=0;
 offered&=255;
 if(!offered)return 0;
 jip4_count(0);
 if(!c||!g_fov_base||jip4_word(c,0)!=g_fov_base+0xb392a8||
    jip4_word(c,0x170)!=2||jip4_word(c,0x1e0)!=0||jip4_word(c,0x1dc)!=30){jip4_count(8);return offered;}
 if(*(BYTE*)(ULONG_PTR)(c+0x17c)){jip4_count(9);return offered;}
 if(*(BYTE*)(ULONG_PTR)(c+0x1b8)){jip4_count(10);return offered;}
 if(__atomic_exchange_n(&g_jip4_lock,1,__ATOMIC_ACQUIRE)){jip4_count(7);return offered;}
 for(i=0;i<4;i++)id[i]=jip4_word(c,0x154+4*i);
 lo=jip4_word(c,0x608);hi=jip4_word(c,0x60c);
 for(i=0;i<JIP4_SLOTS;i++){
  if(g_jip4_slots[i].conduit==c){s=&g_jip4_slots[i];break;}
  if(!g_jip4_slots[i].conduit){if(empty==JIP4_SLOTS)empty=i;continue;}
  age=now-g_jip4_slots[i].native_tick;
  if(age>=30000&&age<=0x7fffffffUL&&(stale==JIP4_SLOTS||age>oldest_age)){stale=i;oldest_age=age;}
 }
 if(!s){
  if(empty!=JIP4_SLOTS)s=&g_jip4_slots[empty];
  else if(stale!=JIP4_SLOTS){s=&g_jip4_slots[stale];jip4_count(5);}
  else{jip4_count(6);answer=offered;goto done;}
  reset=1;
 }else{
  for(i=0;i<4;i++)if(s->identity[i]!=id[i])reset=1;
  if(hi<s->next_hi||(hi==s->next_hi&&lo<s->next_lo))reset=1;
  if((DWORD)(now-s->native_tick)>0x7fffffffUL){reset=1;jip4_count(4);}
 }
 if(reset){
  /* One initial grant also tolerates a newly observed conduit after native
   * connection setup. Native's earlier forced send may precede it: bounded
   * initial two-packet adjacency is intentional, not an accumulating burst. */
  for(j=0;j<sizeof(*s)/sizeof(DWORD);j++)((DWORD*)s)[j]=0;
  s->conduit=c;s->generation=++g_jip4_generation;
  for(i=0;i<4;i++)s->identity[i]=id[i];
  s->native_tick=now;s->resets=1;jip4_count(3);answer=offered;
 }else{
  elapsed=now-s->native_tick;s->native_tick=now;
  /* Reduce first to prevent elapsed*30 overflow after long pauses. */
  credit=s->phase+(LONG)((elapsed%1000)*30);
  if(elapsed>=1000){answer=offered;s->missed+=elapsed/1000;}
  else answer=credit>=970?offered:0;
  /* credit+30 is nonnegative. Modulo skips whole missed deadlines while
   * preserving at most 1 ms of quantization debt, never stored burst credit. */
  s->phase=answer?((credit+30)%1000)-30:credit;
 }
 s->next_lo=lo;s->next_hi=hi;
 s->last_send_lo=jip4_word(c,0x1c0);s->last_send_hi=jip4_word(c,0x1c4);
 if(answer){++s->allowed;jip4_count(1);}else{++s->held;jip4_count(2);}
 done:__atomic_store_n(&g_jip4_lock,0,__ATOMIC_RELEASE);return answer;
}

__declspec(naked) static void jip4_send_wrap(void){__asm{
 _emit 0x0f
 _emit 0x1f
 _emit 0x40
 _emit 0x34
 /* No-data path replays native instructions without observer/API overhead. */
 test al,al
 jz replay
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
 movzx eax,byte ptr [ebx+1ch]
 push eax
 /* PUSHFD+PUSHAD consumed 36 bytes: original ESP+AC == saved frame+D0. */
 push dword ptr [ebx+0d0h]
 push dword ptr [ebx+4]
 call np4_eligible
 add esp,0ch
 /* Preserve EAX's high 24 bits and every other native register. */
 mov byte ptr [ebx+1ch],al
 mov eax,[esp+200h]
 mov fs:[34h],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 replay:
 test al,al
 mov byte ptr [esi+1b8h],al
 jmp dword ptr [g_jip4_cont]
}}

/* Exact native state/data/mode branches, both timers and the 128 guard are
 * validated together. This span contains no image-relocated absolute operands.
 * Exact bytes below come from the pinned native reference image. */
static const BYTE g_jip4_gate_signature[]={
 0x8b,0x86,0x70,0x01,0x00,0x00,0x3b,0xc5,0x0f,0x84,0x1e,0x01,0x00,0x00,0x83,0xf8,
 0x01,0x75,0x2b,0x80,0xbe,0x7c,0x01,0x00,0x00,0x00,0x0f,0x85,0x0c,0x01,0x00,0x00,
 0x8b,0x84,0x24,0xac,0x00,0x00,0x00,0x2b,0x86,0x80,0x01,0x00,0x00,0x83,0xf8,0x64,
 0x0f,0x93,0xc1,0x88,0x8e,0x7c,0x01,0x00,0x00,0xe9,0xea,0x00,0x00,0x00,0x8d,0x8e,
 0x68,0x17,0x00,0x00,0xe8,0x6c,0xb4,0xff,0xff,0x84,0xc0,0x75,0x2d,0x8b,0x8e,0xf4,
 0x97,0x00,0x00,0x3b,0xcd,0x74,0x0a,0x8b,0x11,0x8b,0x02,0xff,0xd0,0x84,0xc0,0x75,
 0x19,0x8b,0x8e,0xf0,0x97,0x00,0x00,0x3b,0xcd,0x74,0x0b,0x8b,0x11,0x8b,0x42,0x08,
 0xff,0xd0,0x84,0xc0,0x75,0x04,0x32,0xc0,0xeb,0x02,0xb0,0x01,0x39,0xae,0xe0,0x01,
 0x00,0x00,0x74,0x76,0x80,0xbe,0xb8,0x01,0x00,0x00,0x00,0x0f,0x85,0xa8,0x00,0x00,
 0x00,0x8d,0xbe,0x40,0x05,0x00,0x00,0x8b,0xcf,0xe8,0xc7,0xb5,0xdb,0xff,0x84,0xc0,
 0x74,0x1d,0x8b,0x86,0x20,0x05,0x00,0x00,0x03,0x84,0x24,0xac,0x00,0x00,0x00,0xc6,
 0x86,0xb8,0x01,0x00,0x00,0x01,0x33,0xc9,0x89,0x07,0x89,0x4f,0x04,0xeb,0x6d,0x8b,
 0x94,0x24,0xac,0x00,0x00,0x00,0x39,0x17,0x77,0x62,0x8b,0x86,0x20,0x05,0x00,0x00,
 0x03,0x07,0x33,0xc9,0x3b,0xc2,0xc6,0x86,0xb8,0x01,0x00,0x00,0x01,0x89,0x07,0x89,
 0x4f,0x04,0x77,0x48,0x90,0x8b,0x86,0x20,0x05,0x00,0x00,0x03,0x07,0x33,0xc9,0x3b,
 0xc2,0x89,0x07,0x89,0x4f,0x04,0x76,0xed,0xeb,0x32,0x80,0xbe,0xb8,0x01,0x00,0x00,
 0x00,0x75,0x36,0x84,0xc0,0x88,0x86,0xb8,0x01,0x00,0x00,0x75,0x2c,0x8b,0x84,0x24,
 0xac,0x00,0x00,0x00,0x2b,0x86,0xc0,0x01,0x00,0x00,0x3d,0x4d,0x01,0x00,0x00,0x0f,
 0x97,0xc1,0x88,0x8e,0xb8,0x01,0x00,0x00,0x89,0x6c,0x24,0x70,0x80,0xbe,0xb8,0x01,
 0x00,0x00,0x00,0x0f,0x84,0xb1,0x01,0x00,0x00,0x8b,0x86,0x08,0x06,0x00,0x00,0x2b,
 0x86,0x38,0x17,0x00,0x00,0x8b,0x96,0x0c,0x06,0x00,0x00,0x3d,0x80,0x00,0x00,0x00,
 0x89,0x54,0x24,0x70,0x89,0x6c,0x24,0x70,0x0f,0x82,0x8c,0x01,0x00,0x00
};
static int jip4_signatures(void){
 /* The native maintenance function creates this exact stack timestamp before
  * the guarded eligibility branches; the hook reuses it without an API call. */
 static const BYTE clock[]={0x8d,0x84,0x24,0xac,0,0,0,0x50,0xe8,0x3e,0x46,0xfc,0xff,0x83,0xc4,4};
 static const BYTE sent[]={0x8b,0x44,0x24,0x24,0x8b,0x4c,0x24,0x28,0x89,0x86,0xc0,1,0,0,0x89,0x8e,0xc4,1,0,0,0xc6,0x86,0xb8,1,0,0,0};
 static const BYTE ready[]={0x80,0xb9,0x7c,1,0,0,0,0x75,0x0c,0x80,0xb9,0xb8,1,0,0,0,0x75,3,0x33,0xc0,0xc3,0xb8,1,0,0,0,0xc3};
 if(!g_fov_base)return 0;
 return guide72_signature(g_fov_base+0x26df55,clock,sizeof(clock))&&
  guide72_signature(g_fov_base+0x26f1bb,g_jip4_gate_signature,sizeof(g_jip4_gate_signature))&&
  guide72_signature(g_fov_base+0x26d749,sent,sizeof(sent))&&
  guide72_signature(g_fov_base+0x266fd0,ready,sizeof(ready));
}
static int jip4_install_hooks(void){
 BYTE saved[8],patch[8];DWORD a=g_fov_base+0x26f2be,old,tmp,i,mask=0;int ok;
 if(g_jip4_attempted)return g_jip4_installed&&!g_jip4_error;
 g_jip4_attempted=1;
 if(!pVirtualProtect||!g_guide72_flush||!jip4_signatures()){g_jip4_error=1;return 0;}
 for(i=0;i<8;i++){saved[i]=((BYTE*)(ULONG_PTR)a)[i];patch[i]=0x90;}
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)jip4_send_wrap-(a+5);g_jip4_cont=a+8;
 if(!pVirtualProtect((void*)(ULONG_PTR)a,8,0x40,&old)){g_jip4_error=2;return 0;}
 for(i=0;i<8;i++)((BYTE*)(ULONG_PTR)a)[i]=patch[i];mask=1;
 ok=g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffff,(void*)(ULONG_PTR)a,8);
 if(!pVirtualProtect((void*)(ULONG_PTR)a,8,old,&tmp))ok=0;
 if(!ok){
  g_jip4_error=3;
  if(!pVirtualProtect((void*)(ULONG_PTR)a,8,0x40,&tmp))g_jip4_error=4;
  else{
   for(i=0;i<8;i++)((BYTE*)(ULONG_PTR)a)[i]=saved[i];
   ok=g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffff,(void*)(ULONG_PTR)a,8);
   if(!pVirtualProtect((void*)(ULONG_PTR)a,8,old,&tmp))ok=0;
   if(ok)mask=0;else g_jip4_error=4;
  }
 }
 g_jip4_installed=mask;return mask&&!g_jip4_error;
}
static void jip4_install(void){
 char line[240],*p;int ok=jip4_install_hooks();p=m109_cat(line,ok?"JIP4 READY":"JIP4 INSTALL_FAILED");
 cj1_field(&p," hooks=",g_jip4_installed);cj1_field(&p," error=",g_jip4_error);
 cj1_field(&p," mode0_data_hz=",30);*p=0;m109_atomic_line(line);
}
static void jip4_observe(DWORD now){
 static const char*tn[JIP4_TOTALS]={" offered="," allowed="," held="," resets="," clock_resets="," reclaimed="," table_full="," lock_busy="," unsupported="," control_bypass="," pending_bypass="};
 DWORD i,j;char line[800],*p;JIP4_SLOT*s;
 if(!g_jip4_attempted||__atomic_exchange_n(&g_jip4_report_lock,1,__ATOMIC_ACQUIRE))return;
 if(g_jip4_started&&(DWORD)(now-g_jip4_report_tick)<1000)goto done;
 if(__atomic_exchange_n(&g_jip4_lock,1,__ATOMIC_ACQUIRE))goto done;
 g_jip4_started=1;g_jip4_report_tick=now;
 for(i=0;i<JIP4_SLOTS;i++)for(j=0;j<sizeof(JIP4_SLOT)/sizeof(DWORD);j++)((DWORD*)&g_jip4_report[i])[j]=((DWORD*)&g_jip4_slots[i])[j];
 __atomic_store_n(&g_jip4_lock,0,__ATOMIC_RELEASE);
 for(i=0;i<JIP4_SLOTS;i++){
  s=&g_jip4_report[i];if(!s->conduit)continue;
  if(g_jip4_report_generation[i]==s->generation&&g_jip4_report_allowed[i]==s->allowed&&g_jip4_report_held[i]==s->held)continue;
  g_jip4_report_generation[i]=s->generation;g_jip4_report_allowed[i]=s->allowed;g_jip4_report_held[i]=s->held;
  p=m109_cat(line,"JIP4 CHANNEL");cj1_field(&p," report_tick=",now);cj1_field(&p," conduit=",s->conduit);
  cj1_field(&p," generation=",s->generation);cj1_field(&p," native_tick=",s->native_tick);cj1_field(&p," hz=",30);
  cj1_field(&p," phase_units=",(DWORD)s->phase);cj1_field(&p," allowed=",s->allowed);cj1_field(&p," held=",s->held);
  cj1_field(&p," gap_seconds=",s->missed);cj1_field(&p," next_lo=",s->next_lo);cj1_field(&p," next_hi=",s->next_hi);
  cj1_field(&p," last_send_lo=",s->last_send_lo);cj1_field(&p," last_send_hi=",s->last_send_hi);*p=0;m109_atomic_line(line);
 }
 p=m109_cat(line,"JIP4 TOTAL");cj1_field(&p," tick=",now);cj1_field(&p," hooks=",g_jip4_installed);
 for(i=0;i<JIP4_TOTALS;i++)cj1_field(&p,tn[i],__atomic_load_n(&g_jip4_totals[i],__ATOMIC_RELAXED));*p=0;m109_atomic_line(line);
 done:__atomic_store_n(&g_jip4_report_lock,0,__ATOMIC_RELEASE);
}
/* Test-only export wrapper forwards here; production adds no DLL exports. */
static DWORD jip4_probe_address(DWORD i){
 static const void*p[]={np4_eligible,jip4_install_hooks,jip4_signatures,jip4_send_wrap,&g_jip4_cont,
  &g_fov_base,&g_jip4_attempted,&g_jip4_installed,&g_jip4_error,&g_jip4_slots,&g_jip4_lock,&g_jip4_totals,
  jip4_observe,&g_jip4_report_lock,&g_jip4_started,&g_jip4_report_tick,&g_jip4_generation,
  &pVirtualProtect,&g_guide72_flush,&pVirtualQuery,m109_atomic_line};
 if(i<21)return(DWORD)(ULONG_PTR)p[i];
 if(i==21)return sizeof(JIP4_SLOT);if(i==22)return JIP4_SLOTS;if(i==23)return JIP4_TOTALS;
 return 0;
}
