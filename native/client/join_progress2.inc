/* JIP2: bounded observations of native readiness requests and changed writes.
 * Native image SHA256 c03c4e4e5b04ed972b013b5a124c8e37b339b5c58a1ae82ff1f2c0df95e6d567.
 * No transaction retry, queue manipulation, state write, timeout or FPS change.
 * Submit-return is not an acknowledgement. Unchanged applications bypass the
 * write hook, so absence of an APPLY record does not prove non-receipt.
 */
#define JIP2_CAPACITY 32
#define JIP2_FIELDS 24
typedef struct { DWORD v[JIP2_FIELDS]; } JIP2_ROW;
enum { JIP2_REQUEST=1,JIP2_CAPACITY_REJECT=2,JIP2_STOPPED=3,JIP2_SUBMIT_RETURN=4,JIP2_APPLY=5 };
static JIP2_ROW g_jip2_rows[JIP2_CAPACITY],g_jip2_drain[JIP2_CAPACITY];
static volatile DWORD g_jip2_lock,g_jip2_report_lock,g_jip2_dropped,g_jip2_counts[7];
static DWORD g_jip2_used,g_jip2_sequence,g_jip2_started,g_jip2_tick;
static DWORD g_jip2_attempted,g_jip2_installed,g_jip2_install_error;
static DWORD g_jip2_cont[5],g_jip2_log_global[3];
static int jip2_span(DWORD p,DWORD n){return p>=0x10000&&p<=0xffffffffUL-n&&guide72_range(p,n,0);}
static DWORD jip2_word(DWORD p,DWORD n){return *(DWORD*)(ULONG_PTR)(p+n);}

/* The observer receives PUSHAD registers, followed by the saved EFLAGS.
 * r[0..8] = EDI,ESI,EBP,saved ESP,EBX,EDX,ECX,EAX,EFLAGS.
 * The native stack at the hook begins at r+9. This is also the test interface.
 * Only integer reads/copies and atomics occur here; wrappers additionally save
 * all x87/SSE state, EFLAGS/GPRs and the calling thread's LastError value.
 */
static void CDECL jip2_capture(DWORD kind,const DWORD *r){
 JIP2_ROW row;DWORD i,msg=0,owner=0,target=0,mask,value,local=0,parent=0,pipe=0,conduit,gate=0,caller=0;
 if(kind<1||kind>5||!g_fov_base)return;
 for(i=0;i<JIP2_FIELDS;i++)row.v[i]=0;
 row.v[17]=0xffffffffUL; /* unavailable local flags, distinct from flags=0 */
 if(kind==JIP2_APPLY){
  mask=r[6];if(!(mask&r[4]&0x1e))return;
  jip3r_applied(r);
  target=r[0];value=r[1];
  /* Native code has just resolved this client and read its B28 flags. */
  row.v[7]=jip2_word(target,0xdc);
  row.v[11]=r[7]^r[4];row.v[12]=r[7];row.v[13]=r[4];
 }else{
  /* All four sites have the same native ESP after the callee cleans its
   * argument. The original request and caller remain at +30 and +2c. */
  msg=r[21];caller=r[20];
  if(!jip2_span(msg,0x124)||jip2_word(msg,0)!=g_fov_base+0xb3a838||jip2_word(msg,0xd0)!=0)return;
  mask=jip2_word(msg,0x120);if(!(mask&0x1e))return;
  value=jip2_word(msg,0x11c);row.v[7]=jip2_word(msg,0x118);
  if(kind==JIP2_REQUEST&&
     (caller==g_fov_base+0x29ed65||caller==g_fov_base+0x29edc5))target=r[1];
  if(target&&jip2_span(target,0xb2c)){row.v[11]=jip2_word(target,0xb28);row.v[12]=row.v[11];}
  else target=0;
 }
 owner=kind==JIP2_REQUEST?r[6]:g_fov_base+0x153e520;
 if(!jip2_span(owner,0x113c)||jip2_word(owner,0)!=g_fov_base+0xb3b784)owner=0;
 if(owner){
  local=jip2_word(owner,0x1138);gate=jip2_word(owner,0xf60);
  row.v[14]=jip2_word(owner,0x68);row.v[16]=*(BYTE*)(ULONG_PTR)(owner+0xaf8);
  /* Only follow the pipe chain that the native request is about to use.
   * Outcome hooks already carry that same live pipe in preserved ESI.
   * Applications do not inspect unrelated network pointer chains. */
  if(kind==JIP2_REQUEST&&gate<=2&&!row.v[16])parent=jip2_word(owner,0xca8);
  if(kind!=JIP2_APPLY&&jip2_span(local,0xb2c))row.v[17]=jip2_word(local,0xb28);
  else if(kind==JIP2_APPLY&&target==local)row.v[17]=row.v[11];
 }
 if(kind==JIP2_CAPACITY_REJECT||kind==JIP2_STOPPED||kind==JIP2_SUBMIT_RETURN)pipe=r[1];
 else if(parent&&jip2_span(parent,0xb0c))pipe=jip2_word(parent,0xb08);
 row.v[0]=pGetTickCount?pGetTickCount():0;row.v[1]=kind;
 row.v[3]=caller>=g_fov_base?caller-g_fov_base:caller;
 row.v[4]=msg;row.v[5]=owner;row.v[6]=target;row.v[8]=local;
 row.v[9]=mask;row.v[10]=value;row.v[15]=gate;row.v[18]=pipe;
 /* Valid distinguishes a readable zero from mp1_read's unavailable zero. */
 if(pipe<=0xffffffffUL-0x807c&&jip2_span(pipe+0x48,12)&&jip2_span(pipe+0x8078,4)){
  row.v[19]=1;row.v[20]=jip2_word(pipe,0x4c);row.v[21]=jip2_word(pipe,0x50);
  row.v[22]=(row.v[20]-row.v[21])&0xfff;
  conduit=jip2_word(pipe,0x8078);
  if(jip2_span(conduit,0x178)){
   row.v[19]|=2;row.v[23]=jip2_word(conduit,0x174);
  }
 }
 __atomic_fetch_add(&g_jip2_counts[kind-1],1,__ATOMIC_RELAXED);
 if(kind==JIP2_REQUEST&&owner){
  if(gate>2)__atomic_fetch_add(&g_jip2_counts[5],1,__ATOMIC_RELAXED);
  else if(row.v[16])__atomic_fetch_add(&g_jip2_counts[6],1,__ATOMIC_RELAXED);
 }
 if(__atomic_exchange_n(&g_jip2_lock,1,__ATOMIC_ACQUIRE)){
  __atomic_fetch_add(&g_jip2_dropped,1,__ATOMIC_RELAXED);return;
 }
 row.v[2]=++g_jip2_sequence;
 if(g_jip2_used<JIP2_CAPACITY){
  for(i=0;i<JIP2_FIELDS;i++)g_jip2_rows[g_jip2_used].v[i]=row.v[i];
  ++g_jip2_used;
 }else __atomic_fetch_add(&g_jip2_dropped,1,__ATOMIC_RELAXED);
 __atomic_store_n(&g_jip2_lock,0,__ATOMIC_RELEASE);
}

/* Unique four-byte NOP identifiers allow the emulation tests to locate the
 * actual shipping wrappers without assuming probe and release DLL RVAs match.
 * No native flags/registers are touched before PUSHFD/PUSHAD. The spare part
 * of the aligned save area holds LastError and a masked diagnostic MXCSR. */
__declspec(naked) static void jip2_request_wrap(void){__asm{
 _emit 0x0f
 _emit 0x1f
 _emit 0x40
 _emit 0x01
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
 call jip2_capture
 add esp,8
 mov eax,[esp+200h]
 mov fs:[34h],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 mov eax,[ecx+0f60h]
 jmp dword ptr [g_jip2_cont]
}}
__declspec(naked) static void jip2_capacity_wrap(void){__asm{
 _emit 0x0f
 _emit 0x1f
 _emit 0x40
 _emit 0x02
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
 call jip2_capture
 add esp,8
 mov eax,[esp+200h]
 mov fs:[34h],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 push eax
 mov eax,[g_jip2_log_global]
 mov esi,[eax]
 pop eax
 jmp dword ptr [g_jip2_cont+4]
}}
__declspec(naked) static void jip2_stopped_wrap(void){__asm{
 _emit 0x0f
 _emit 0x1f
 _emit 0x40
 _emit 0x03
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
 push 3
 call jip2_capture
 add esp,8
 mov eax,[esp+200h]
 mov fs:[34h],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 push eax
 mov eax,[g_jip2_log_global+4]
 mov esi,[eax]
 pop eax
 jmp dword ptr [g_jip2_cont+8]
}}
__declspec(naked) static void jip2_submit_wrap(void){__asm{
 _emit 0x0f
 _emit 0x1f
 _emit 0x40
 _emit 0x04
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
 push 4
 call jip2_capture
 add esp,8
 mov eax,[esp+200h]
 mov fs:[34h],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 push eax
 mov eax,[g_jip2_log_global+8]
 mov esi,[eax]
 pop eax
 jmp dword ptr [g_jip2_cont+12]
}}
__declspec(naked) static void jip2_apply_wrap(void){__asm{
 _emit 0x0f
 _emit 0x1f
 _emit 0x40
 _emit 0x05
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
 push 5
 call jip2_capture
 add esp,8
 mov eax,[esp+200h]
 mov fs:[34h],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 mov [edi+0b28h],eax
 jmp dword ptr [g_jip2_cont+16]
}}

static const DWORD g_jip2_sites[5]={0x24ee15,0x24ef7d,0x24f008,0x24eec3,0x29e63d};
static int jip2_signatures(void){
 static const BYTE prologue_a[]={0x6a,0xff,0x68};
 static const BYTE prologue_b[]={0x64,0xa1,0,0,0,0,0x50,0x83,0xec,0x14,0x56,0x57,0xa1};
 static const BYTE prologue_c[]={0x33,0xc4,0x50,0x8d,0x44,0x24,0x20,0x64,0xa3,0,0,0,0};
 static const BYTE request[]={0x8b,0x81,0x60,0x0f,0,0,0x85,0xc0,0x74,0x0e,0x83,0xf8,1,0x74,9,0x83,0xf8,2,0x0f,0x85,0x6a,2,0,0,0x80,0xb9,0xf8,0x0a,0,0,0,0x74,0x1e};
 static const BYTE pipe_gate[]={0x8b,0x89,0xa8,0x0c,0,0,0x8b,0xb1,8,0x0b,0,0,0x8b,0xce,0xe8,9,0xc0,1,0,0x84,0xc0,0x0f,0x85,0x99,1,0,0,0x8d,0x4e,0x48,0xe8,9,0xaf,1,0};
 static const BYTE capacity_test[]={0xd9,0xc9,0xdf,0xf1,0xdd,0xd8,0x0f,0x82,0xf4,0,0,0};
 static const BYTE submit_call[]={0x8d,0x44,0x24,0x0c,0x50,0x8b,0xce,0xc7,0x44,0x24,0x2c,0,0,0,0,0xe8,0x3d,0xb9,1,0};
 static const BYTE cap_after[]={0x85,0xf6,0x75,0x5a,0xe8,0xf4,0x42,0xfe,0xff};
 static const BYTE stopped_after[]={0x85,0xf6,0x75,0x5e,0xe8,0x69,0x42,0xfe,0xff};
 static const BYTE submit_after[]={0x85,0xf6,0x75,0x55,0xe8,0xae,0x43,0xfe,0xff};
 static const BYTE apply_before[]={0x8b,0x8e,0x20,1,0,0,0x8b,0x87,0x28,0x0b,0,0,0x8b,0xb6,0x1c,1,0,0,0x8b,0xd8,0x33,0xde,0x23,0xd9,0x0f,0x84,0x1f,4,0,0,0x33,0xc3,0x83,0xcd,0xff,0xf6,0xc3,1,0x89,0x87,0x28,0x0b,0,0,0x0f,0x84,0x81,0,0,0};
 DWORD i,addr;const BYTE *after[3];
 if(!g_fov_base||!guide72_signature(g_fov_base+0x24edf0,prologue_a,sizeof(prologue_a))||
    mp1_read(g_fov_base+0x24edf0,3)!=g_fov_base+0xa43c82||
    !guide72_signature(g_fov_base+0x24edf7,prologue_b,sizeof(prologue_b))||
    mp1_read(g_fov_base+0x24ee04,0)!=g_fov_base+0xd06d90||
    !guide72_signature(g_fov_base+0x24ee08,prologue_c,sizeof(prologue_c))||
    !guide72_signature(g_fov_base+0x24ee15,request,sizeof(request))||
    !guide72_signature(g_fov_base+0x24ee54,pipe_gate,sizeof(pipe_gate))||
    cj1_byte(g_fov_base+0x24ee77,0)!=0xdd||cj1_byte(g_fov_base+0x24ee77,1)!=5||
    mp1_read(g_fov_base+0x24ee77,2)!=g_fov_base+0xb0b010||
    !guide72_signature(g_fov_base+0x24ee7d,capacity_test,sizeof(capacity_test))||
    !guide72_signature(g_fov_base+0x24eeaf,submit_call,sizeof(submit_call))||
    !guide72_signature(g_fov_base+0x29e617,apply_before,sizeof(apply_before)))return 0;
 after[0]=cap_after;after[1]=stopped_after;after[2]=submit_after;
 for(i=0;i<3;i++){
  addr=g_fov_base+g_jip2_sites[i+1];
  if(cj1_byte(addr,0)!=0x8b||cj1_byte(addr,1)!=0x35||
     mp1_read(addr,2)!=g_jip2_log_global[i]||!guide72_signature(addr+6,after[i],9))return 0;
 }
 return 1;
}
/* Apply at initial XNetStartup, before a join can enter these native paths.
 * Validate every site before the first write. Keep each continuation valid even
 * if the OS refuses rollback; the mask reports any hooks that remain installed.
 */
static int jip2_install_hooks(void){
 BYTE saved[5][6],patch[6];DWORD i,j,addr,old,tmp,original_protection[5],mask=0;int ok;
 const void *wrap[5];
 if(g_jip2_attempted)return g_jip2_installed==31&&!g_jip2_install_error;
 g_jip2_attempted=1;
 g_jip2_log_global[0]=g_fov_base+0x113d748;g_jip2_log_global[1]=g_fov_base+0x113d738;g_jip2_log_global[2]=g_fov_base+0x113d75c;
 if(!pVirtualProtect||!g_guide72_flush||!jip2_signatures()){g_jip2_install_error=1;return 0;}
 wrap[0]=jip2_request_wrap;wrap[1]=jip2_capacity_wrap;wrap[2]=jip2_stopped_wrap;wrap[3]=jip2_submit_wrap;wrap[4]=jip2_apply_wrap;
 for(i=0;i<5;i++){
  addr=g_fov_base+g_jip2_sites[i];g_jip2_cont[i]=addr+6;
  for(j=0;j<6;j++)saved[i][j]=((BYTE*)(ULONG_PTR)addr)[j];
 }
 for(i=0;i<5;i++){
  addr=g_fov_base+g_jip2_sites[i];patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)wrap[i]-(addr+5);patch[5]=0x90;
  if(!pVirtualProtect((void*)(ULONG_PTR)addr,6,0x40,&old)){g_jip2_install_error=2;break;}
  original_protection[i]=old;
  for(j=0;j<6;j++)((BYTE*)(ULONG_PTR)addr)[j]=patch[j];mask|=1UL<<i;
  ok=g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffff,(void*)(ULONG_PTR)addr,6);
  if(!pVirtualProtect((void*)(ULONG_PTR)addr,6,old,&tmp))ok=0;
  if(!ok){g_jip2_install_error=3;break;}
 }
 if(mask!=31||g_jip2_install_error){
  for(i=0;i<5;i++)if(mask&(1UL<<i)){
   addr=g_fov_base+g_jip2_sites[i];
   if(!pVirtualProtect((void*)(ULONG_PTR)addr,6,0x40,&old)){g_jip2_install_error=4;continue;}
   for(j=0;j<6;j++)((BYTE*)(ULONG_PTR)addr)[j]=saved[i][j];
   ok=g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffff,(void*)(ULONG_PTR)addr,6);
   if(!pVirtualProtect((void*)(ULONG_PTR)addr,6,original_protection[i],&tmp))ok=0;
   if(ok)mask&=~(1UL<<i);else g_jip2_install_error=4;
  }
 }
 g_jip2_installed=mask;return mask==31&&!g_jip2_install_error;
}
static void jip2_install(void){
 char line[180],*p;int ok=jip2_install_hooks();
 p=m109_cat(line,ok?"JIP2 READY":"JIP2 INSTALL_FAILED");
 cj1_field(&p," hook_mask=",g_jip2_installed);cj1_field(&p," error=",g_jip2_install_error);
 *p=0;m109_atomic_line(line);
}
/* Independent of events: a stalled join may never generate the request.
 * The existing native roster lock protects these optional pointer chains;
 * it is acquired only by the once/second sampler, never by a hook. */
static void jip2_queue_snapshot(DWORD now){
 DWORD owner=g_fov_base+0x153e520,phase,gate,af8,local,flags=0xffffffffUL,parent,pipe,conduit=0;
 DWORD valid=0,head=0,tail=0,used=0,stopped=0;char line[600],*p;
 if(!g_jip2_installed||mp1_read(owner,0)!=g_fov_base+0xb3b784||mp1_read(owner,0x68)!=7)return;
 ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231550))();
 phase=mp1_read(owner,0x68);gate=mp1_read(owner,0xf60);af8=cj1_byte(owner,0xaf8);
 local=mp1_read(owner,0x1138);
 if(jip2_span(local,0xb2c)){flags=jip2_word(local,0xb28);valid|=4;}
 parent=mp1_read(owner,0xca8);pipe=mp1_read(parent,0xb08);
 if(pipe<=0xffffffffUL-0x807c&&jip2_span(pipe+0x48,12)&&jip2_span(pipe+0x8078,4)){
  valid|=1;head=jip2_word(pipe,0x4c);tail=jip2_word(pipe,0x50);used=(head-tail)&0xfff;
  conduit=jip2_word(pipe,0x8078);
  if(jip2_span(conduit,0x178)){valid|=2;stopped=jip2_word(conduit,0x174);}
 }
 ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231560))();
 if(phase!=7)return;
 p=m109_cat(line,"JIP2 QUEUE");cj1_field(&p," tick=",now);cj1_field(&p," phase=",phase);
 cj1_field(&p," gate_f60=",gate);cj1_field(&p," host_af8=",af8);cj1_field(&p," local=",local);
 cj1_field(&p," flags=",flags);cj1_field(&p," pipe=",pipe);cj1_field(&p," valid=",valid);
 cj1_field(&p," head=",head);cj1_field(&p," tail=",tail);cj1_field(&p," used=",used);
 cj1_field(&p," conduit=",conduit);cj1_field(&p," stopped=",stopped);*p=0;m109_atomic_line(line);
}
static void jip2_observe(DWORD now){
 static const char *names[JIP2_FIELDS]={" tick="," kind="," seq="," caller_rva="," msg="," owner="," target="," target_id="," local="," mask="," value="," before="," after="," changed="," phase="," gate_f60="," host_af8="," local_flags="," pipe="," pipe_valid="," head="," tail="," used="," stopped="};
 static const char *counts[7]={" requests="," capacity_reject="," stopped_reject="," submit_return="," changed_write="," state_reject="," local_direct="};
 DWORD i,j,n,totals[7],dropped;char line[1000],*p;
 if(!g_jip2_attempted||__atomic_exchange_n(&g_jip2_report_lock,1,__ATOMIC_ACQUIRE))return;
 if(g_jip2_started&&(DWORD)(now-g_jip2_tick)<1000){__atomic_store_n(&g_jip2_report_lock,0,__ATOMIC_RELEASE);return;}
 if(__atomic_exchange_n(&g_jip2_lock,1,__ATOMIC_ACQUIRE)){__atomic_store_n(&g_jip2_report_lock,0,__ATOMIC_RELEASE);return;}
 g_jip2_started=1;g_jip2_tick=now;n=g_jip2_used;
 for(i=0;i<n;i++)for(j=0;j<JIP2_FIELDS;j++)g_jip2_drain[i].v[j]=g_jip2_rows[i].v[j];
 g_jip2_used=0;__atomic_store_n(&g_jip2_lock,0,__ATOMIC_RELEASE);
 for(i=0;i<7;i++)totals[i]=__atomic_load_n(&g_jip2_counts[i],__ATOMIC_RELAXED);
 dropped=__atomic_load_n(&g_jip2_dropped,__ATOMIC_RELAXED);
 for(i=0;i<n;i++){
  p=m109_cat(line,"JIP2 EVENT");for(j=0;j<JIP2_FIELDS;j++)cj1_field(&p,names[j],g_jip2_drain[i].v[j]);
  *p=0;m109_atomic_line(line);
 }
 jip2_queue_snapshot(now);
 p=m109_cat(line,"JIP2 TOTAL");cj1_field(&p," tick=",now);cj1_field(&p," hooks=",g_jip2_installed);
 for(i=0;i<7;i++)cj1_field(&p,counts[i],totals[i]);cj1_field(&p," dropped=",dropped);
 *p=0;m109_atomic_line(line);
 __atomic_store_n(&g_jip2_report_lock,0,__ATOMIC_RELEASE);
}
