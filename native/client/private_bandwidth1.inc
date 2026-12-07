/* PBW1 experimental private-host SMALL connected-group policy.
 * Native 64F5D0 deliberately falls back to a shared60000bps below5 remote
 * connected partners. The native allocator then divides that across clients.
 * Only this verified online-private host fallback selects262144bps. Larger
 * groups retain native learning; guests, LAN, dedicated and explicit fixed
 * configurations retain native behavior. No global history writes or leases.
 * Both callbacks preserve original CPU/FP state except their intended EAX.
 * Startup-only installation: never used as an in-progress live hotpatch.
 */
#define PBW1_BUDGET 262144UL
#define PBW1_NATIVE_FALLBACK 60000UL
#define PBW1_TOTALS 6
static DWORD g_online_host_active,g_dedicated_advert_active;
static DWORD g_pbw1_attempted,g_pbw1_installed,g_pbw1_error,g_pbw1_enabled;
static DWORD g_pbw1_selector_cont,g_pbw1_getter,g_pbw1_started,g_pbw1_tick;
static volatile DWORD g_pbw1_totals[PBW1_TOTALS],g_pbw1_report_lock;
typedef struct {
 DWORD owner,local,host,phase,match_type,authority,dedicated,configuration;
 DWORD allocator,frequency,configured,working,saved,learning,period_lo,period_hi;
 DWORD native_enabled,override_mode,mask,connected,native_count,local_index;
 DWORD local_flag,host_flag,published_lo,published_hi;
} PBW1_STATE;
static int pbw1_readable(DWORD a,DWORD n){
 return a>=0x10000UL&&n&&a<=0xffffffffUL-n&&guide72_range(a,n,0);
}
static DWORD pbw1_word(DWORD a){return *(const volatile DWORD*)(ULONG_PTR)a;}
static DWORD pbw1_byte(DWORD a){return *(const volatile BYTE*)(ULONG_PTR)a;}
static DWORD pbw1_popcount(DWORD n){DWORD count=0;while(n){n&=n-1;++count;}return count;}
/* Caller owns a live native callback object, or holds native roster lock.
 * Readability checks supplement layout/ownership checks; no cached heap pointers.
 * A changing snapshot fails closed. This is not an atomic snapshot of all game
 * memory; allocator fields are reread to reject observable callback transitions.
 */
static int CDECL pbw1_snapshot(DWORD owner,PBW1_STATE*s){
 DWORD b=g_fov_base,local,holder,state,mask,host;
 if(!s)return 0;mem_zero(s,sizeof(*s));
 if(!b||b>0xffffffffUL-0x1542c0dUL||owner!=b+0x153e520UL||
    !pbw1_readable(owner,0x1154)||!pbw1_readable(b+0x1542c0cUL,1)||
    pbw1_word(owner)!=b+0xb3b784UL)return 0;
 local=pbw1_word(owner+0xe00);host=pbw1_word(owner+0xca8);
 holder=pbw1_word(owner+0xe28);
 if(!pbw1_readable(local,0x1e8)||!pbw1_readable(holder,12)||
    pbw1_word(local)!=b+0xb3e5e0UL||pbw1_word(local+0x44)!=owner)return 0;
 state=pbw1_word(holder+8);if(!pbw1_readable(state,0x25c))return 0;
 s->owner=owner;s->local=local;s->host=host;s->phase=pbw1_word(owner+0x68);
 s->match_type=pbw1_word(owner+0x10);s->authority=pbw1_byte(owner+0xaf8);
 s->dedicated=pbw1_byte(b+0x1542c0cUL);s->configuration=pbw1_word(owner+0xe7c);
 s->allocator=pbw1_word(owner+0xe80);s->frequency=pbw1_word(owner+0xe84);
 s->configured=pbw1_word(owner+0xe88);s->working=pbw1_word(owner+0xe98);
 s->saved=pbw1_word(owner+0xea0);s->learning=pbw1_byte(owner+0xed8);
 s->period_lo=pbw1_word(owner+0xee0);s->period_hi=pbw1_word(owner+0xee4);
 s->native_enabled=pbw1_byte(owner+0x1151);s->override_mode=pbw1_byte(owner+0xef0);
 mask=pbw1_word(local+0x1c0);s->mask=mask;s->connected=pbw1_word(local+0x1c4);
 s->native_count=pbw1_word(state+0x258);s->local_index=pbw1_word(local+0xdc);
 s->local_flag=pbw1_byte(local+0x1b0);s->host_flag=pbw1_byte(local+0x1b1);
 s->published_lo=pbw1_word(local+0x1e0);s->published_hi=pbw1_word(local+0x1e4);
 return pbw1_word(owner)==b+0xb3b784UL&&pbw1_word(owner+0xe00)==local&&
  pbw1_word(owner+0xca8)==host&&pbw1_word(owner+0xe28)==holder&&pbw1_word(holder+8)==state&&
  pbw1_word(local)==b+0xb3e5e0UL&&pbw1_word(local+0x44)==owner&&
  pbw1_word(local+0x1c0)==mask&&pbw1_word(local+0x1c4)==s->connected&&
  pbw1_word(state+0x258)==s->native_count&&pbw1_word(owner+0x68)==s->phase&&
  pbw1_word(owner+0xe7c)==s->configuration&&pbw1_word(owner+0xe80)==s->allocator&&
  pbw1_word(owner+0xe98)==s->working&&pbw1_word(owner+0xee0)==s->period_lo&&
  pbw1_word(owner+0xee4)==s->period_hi;
}
static int pbw1_eligible_state(const PBW1_STATE*s,DWORD descriptor,DWORD publication){
 if(!g_online_host_active||g_dedicated_advert_active||s->dedicated||s->phase!=7||
    s->match_type!=1||s->authority!=1||s->configuration!=2||s->native_enabled!=1||
    s->override_mode||s->frequency!=30||s->learning!=1||s->period_lo||
    s->period_hi!=0x80000000UL||s->local!=s->host||s->local_flag!=1||s->host_flag!=1||
    s->connected<2||s->connected>5||s->connected!=pbw1_popcount(s->mask)||
    s->native_count!=s->connected||s->local_index>=32||!(s->mask&(1UL<<s->local_index))||
    ((descriptor||publication)&&descriptor!=s->local)||s->allocator>5)return 0;
 if(publication&&(s->allocator!=4||s->configured!=PBW1_BUDGET||
     s->working!=PBW1_BUDGET||s->saved!=PBW1_BUDGET))return 0;
 return 1;
}
/* Test ABI: CDECL (owner, optional local descriptor, require selected budget). */
static int CDECL pbw1_context(DWORD owner,DWORD descriptor,DWORD publication){
 PBW1_STATE s;return pbw1_snapshot(owner,&s)&&pbw1_eligible_state(&s,descriptor,publication);
}
static DWORD CDECL pbw1_select(DWORD owner){
 DWORD selected;__atomic_fetch_add(&g_pbw1_totals[0],1,__ATOMIC_RELAXED);
 selected=g_pbw1_enabled&&pbw1_context(owner,0,0);
 __atomic_fetch_add(&g_pbw1_totals[selected?1:2],1,__ATOMIC_RELAXED);
 return selected?PBW1_BUDGET:PBW1_NATIVE_FALLBACK;
}
/* Zero is a wrapper-only sentinel: replay ORIGINAL getter with original ECX.
 * Do not substitute a fabricated history value on any failed context check. */
static void pbw2_window(char **text);
static DWORD pbw2_publication(DWORD descriptor, DWORD history);
static DWORD CDECL pbw1_publish(DWORD descriptor,DWORD history){
 DWORD selected=0,b=g_fov_base,estimate=0;__atomic_fetch_add(&g_pbw1_totals[3],1,__ATOMIC_RELAXED);
 DWORD adaptive = pbw2_publication(descriptor, history);
 if (adaptive) return adaptive;
 if(g_pbw1_enabled&&b&&history==b+0x113e260UL&&
    pbw1_readable(history,8)&&pbw1_byte(history)==1)
  {selected=pbw1_context(b+0x153e520UL,descriptor,1);estimate=pbw1_word(history+4);}
 __atomic_fetch_add(&g_pbw1_totals[selected?4:5],1,__ATOMIC_RELAXED);
 /* Capacity advertisement is a floor, not a mirror of current workload.
  * Retain any higher native learned capacity without mutating its history. */
 return selected?(estimate>PBW1_BUDGET?estimate:PBW1_BUDGET):0;
}
__declspec(naked) static void pbw1_selector_wrap(void){__asm{
 _emit 0x0f
 _emit 0x1f
 _emit 0x40
 _emit 0x71
 /* Replaces MOV EAX,60000 only. CMP's flags before it belong to JNE64FB35. */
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
 push dword ptr [ebx+4]
 call pbw1_select
 add esp,4
 mov [ebx+1ch],eax
 mov eax,[esp+200h]
 mov fs:[34h],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jmp dword ptr [g_pbw1_selector_cont]
}}
__declspec(naked) static void pbw1_publisher_wrap(void){__asm{
 _emit 0x0f
 _emit 0x1f
 _emit 0x40
 _emit 0x72
 /* Original661B20 is MOV EAX,[ECX+4];RET: preserve flags and all other regs. */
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
 push dword ptr [ebx+18h]
 push dword ptr [ebx+4]
 call pbw1_publish
 add esp,8
 test eax,eax
 jz native_getter
 mov [ebx+1ch],eax
 mov eax,[esp+200h]
 mov fs:[34h],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 ret
 native_getter:
 mov eax,[esp+200h]
 mov fs:[34h],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jmp dword ptr [g_pbw1_getter]
}}
static int pbw1_signatures(void){
 static const BYTE guard[]={0x39,0xae,0x7c,0x0e,0,0,0x75,0x24,0x38,0x9e,0xf8,0x0a,0,0,0x74,0x1c,0x8b,6,0x8b,0x50,0x20,0xff,0xd2,0x84,0xc0,0x74,0x11};
 static const BYTE count[]={0x8b,0x86,0,0x0e,0,0,0x8b,0x80,0xc4,1,0,0,0x3b,0xc3,0x89,0x44,0x24,0x14,0x76,7,0x83,0xe8,1,0x89,0x44,0x24,0x14};
 static const BYTE gate[]={0xbd,5,0,0,0,0x39,0x9e,0xe0,0x0e,0,0,0x0f,0x85,2,2,0,0,0x81,0xbe,0xe4,0x0e,0,0,0,0,0,0x80,0x0f,0x85,0xf2,1,0,0,0x39,0x6c,0x24,0x14,0x0f,0x83,0x13,1,0,0,0x83,0xbe,0x80,0x0e,0,0,4,0xb8,0x60,0xea,0,0,0x75,0x0c,0x39,0x86,0x98,0x0e,0,0,0x0f,0x84,0xce,1,0,0};
 static const BYTE writes[]={0x51,0x89,0x86,0x88,0x0e,0,0,0x89,0x86,0x98,0x0e,0,0,0x89,0x86,0xa0,0x0e,0,0,0x8b,0xc4,0x89,0x64,0x24,0x18,0x51,0xc7,0,4,0,0,0,0x8b,0xc4,0x8b,0xce,0x89,0x64,0x24,0x1c,0xc7,0,4,0,0,0,0xe8,0x1a,0x26,0xff,0xff};
 static const BYTE call[]={0xe8,0x34,0x51,0,0,0x8b,0xe8,0x89,0x5c,0x24,0x18};
 static const BYTE getter[]={0x8b,0x41,4,0xc3},enabled[]={0x8a,0x81,0x51,0x11,0,0,0xc3};
 static const BYTE lock_tail[]={0xe9,0xc6,0x71,2,0};
 static const BYTE unlock_tail[]={0x64,0xa1,0,0,0,0,0x50,0x56,0x57};
 DWORD b=g_fov_base;
 if(!b||!guide72_signature(b+0x24f600,guard,sizeof(guard))||
  !guide72_signature(b+0x24f64b,count,sizeof(count))||!guide72_signature(b+0x24fafe,gate,sizeof(gate))||
  !guide72_signature(b+0x24fb43,writes,sizeof(writes))||!guide72_signature(b+0x25c9e7,call,sizeof(call))||
  !guide72_signature(b+0x261b20,getter,sizeof(getter))||!guide72_signature(b+0x28acd0,enabled,sizeof(enabled))||
  !pbw1_readable(b+0x25c9d1,0x16)||!pbw1_readable(b+0xb3b7a4,4)||
  !pbw1_readable(b+0x231550,10)||!pbw1_readable(b+0x231560,16)||
  !guide72_signature(b+0x231555,lock_tail,sizeof(lock_tail))||
  !guide72_signature(b+0x231567,unlock_tail,sizeof(unlock_tail)))return 0;
 /* Validate relocated history operands and exact virtual-enable accessor. */
 return pbw1_byte(b+0x25c9d1)==0x80&&pbw1_byte(b+0x25c9d2)==0x3d&&
  pbw1_word(b+0x25c9d3)==b+0x113e260UL&&pbw1_byte(b+0x25c9d7)==0&&
  pbw1_byte(b+0x25c9e2)==0xb9&&pbw1_word(b+0x25c9e3)==b+0x113e260UL&&
  pbw1_word(b+0xb3b7a4)==b+0x28acd0UL&&
  pbw1_byte(b+0x231550)==0xb9&&pbw1_word(b+0x231551)==b+0xe7a000UL&&
  pbw1_byte(b+0x231560)==0x6a&&pbw1_byte(b+0x231561)==0xff&&
  pbw1_byte(b+0x231562)==0x68&&pbw1_word(b+0x231563)==b+0xa416feUL;
}
/* Both sites are transparent while disabled. A partial startup install cannot
 * change policy. Every protection/flush/readback failure attempts full rollback;
 * unrecoverable protection/byte state is reported and never enables PBW1. */
static int pbw1_write(DWORD a,const BYTE*p,DWORD*old,DWORD*touched){
 DWORD i,tmp;int ok;
 if(!pVirtualProtect((void*)(ULONG_PTR)a,5,0x40,old))return 0;
 *touched=1;for(i=0;i<5;i++)((BYTE*)(ULONG_PTR)a)[i]=p[i];
 ok=g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffffUL,(void*)(ULONG_PTR)a,5);
 if(!guide72_signature(a,p,5))ok=0;
 if(!pVirtualProtect((void*)(ULONG_PTR)a,5,*old,&tmp))ok=0;
 return ok;
}
static int pbw1_restore(DWORD a,const BYTE*p,DWORD old){
 DWORD i,tmp;int ok;
 if(!pVirtualProtect((void*)(ULONG_PTR)a,5,0x40,&tmp))return 0;
 for(i=0;i<5;i++)((BYTE*)(ULONG_PTR)a)[i]=p[i];
 ok=g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffffUL,(void*)(ULONG_PTR)a,5);
 if(!guide72_signature(a,p,5))ok=0;
 if(!pVirtualProtect((void*)(ULONG_PTR)a,5,old,&tmp))ok=0;
 return ok;
}
static int pbw1_install_hooks(void){
 static const BYTE original[2][5]={{0xb8,0x60,0xea,0,0},{0xe8,0x34,0x51,0,0}};
 BYTE patch[2][5];DWORD a[2],old[2]={0,0},touched[2]={0,0},i;int rollback=1;
 if(g_pbw1_attempted)return g_pbw1_enabled&&!g_pbw1_error;
 g_pbw1_attempted=1;g_pbw1_enabled=0;
 if(!pVirtualProtect||!g_guide72_flush||!pbw1_signatures()){g_pbw1_error=1;return 0;}
 a[0]=g_fov_base+0x24fb30;a[1]=g_fov_base+0x25c9e7;
 g_pbw1_selector_cont=a[0]+5;g_pbw1_getter=g_fov_base+0x261b20;
 patch[0][0]=0xe9;*(DWORD*)(patch[0]+1)=(DWORD)(ULONG_PTR)pbw1_selector_wrap-(a[0]+5);
 patch[1][0]=0xe8;*(DWORD*)(patch[1]+1)=(DWORD)(ULONG_PTR)pbw1_publisher_wrap-(a[1]+5);
 for(i=0;i<2;i++){
  if(!pbw1_write(a[i],patch[i],&old[i],&touched[i])){g_pbw1_error=2+i;goto undo;}
 }
 if(!guide72_signature(a[0],patch[0],5)||!guide72_signature(a[1],patch[1],5)){
  g_pbw1_error=4;goto undo;
 }
 g_pbw1_installed=3;__atomic_store_n(&g_pbw1_enabled,1,__ATOMIC_RELEASE);return 1;
 undo:
 for(i=2;i>0;i--)if(touched[i-1]&&!pbw1_restore(a[i-1],original[i-1],old[i-1]))rollback=0;
 for(i=0;i<2;i++)if(!guide72_signature(a[i],original[i],5)){
  rollback=0;g_pbw1_installed|=1UL<<i;
 }
 if(!rollback)g_pbw1_error=5;
 return 0;
}
static void pbw1_install(void){
 char line[200],*p;int ok=pbw1_install_hooks();
 p=m109_cat(line,ok?"PBW1 READY experimental private fallback":"PBW1 INSTALL_FAILED disabled");
 cj1_field(&p," hooks=",g_pbw1_installed);cj1_field(&p," error=",g_pbw1_error);
 cj1_field(&p," budget_bps=",PBW1_BUDGET);cj1_field(&p," max_remote=",4);*p=0;m109_atomic_line(line);
}
static void pbw1_observe(DWORD now){
 static const char*names[PBW1_TOTALS]={" select_calls="," selected="," select_native="," publish_calls="," published="," publish_native="};
 PBW1_STATE s;DWORD i,valid=0,eligible=0;char line[900],*p;
 if(!g_pbw1_attempted||__atomic_exchange_n(&g_pbw1_report_lock,1,__ATOMIC_ACQUIRE))return;
 if(g_pbw1_started&&(DWORD)(now-g_pbw1_tick)<5000)goto done;
 g_pbw1_started=1;g_pbw1_tick=now;mem_zero(&s,sizeof(s));
 /* Same native roster-lock convention as Match Info. Copy only; no disk/API
  * output within the lock. The callback selectors never acquire this lock. */
 if(g_fov_base&&g_pbw1_installed==3&&!g_pbw1_error){
  ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231550))();
  valid=pbw1_snapshot(g_fov_base+0x153e520UL,&s);
  if(valid)eligible=pbw1_eligible_state(&s,s.local,1);
  ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231560))();
 }
 p=m109_cat(line,"PBW1 WINDOW");cj1_field(&p," tick=",now);cj1_field(&p," enabled=",g_pbw1_enabled);
 cj1_field(&p," valid=",valid);cj1_field(&p," selected_state=",eligible);
 cj1_field(&p," phase=",s.phase);cj1_field(&p," type=",s.match_type);cj1_field(&p," authority=",s.authority);
 cj1_field(&p," config=",s.configuration);cj1_field(&p," allocator=",s.allocator);
 cj1_field(&p," working_bps=",s.working);cj1_field(&p," configured_bps=",s.configured);
 cj1_field(&p," published_bps=",s.published_lo);cj1_field(&p," published_high=",s.published_hi);
 cj1_field(&p," mask=",s.mask);cj1_field(&p," connected=",s.connected);cj1_field(&p," native_count=",s.native_count);
 cj1_field(&p," hz=",s.frequency);cj1_field(&p," online_host=",g_online_host_active);
 cj1_field(&p," dedi_adv=",g_dedicated_advert_active);cj1_field(&p," dedi=",s.dedicated);
 cj1_field(&p," native_enable=",s.native_enabled);cj1_field(&p," override=",s.override_mode);
 cj1_field(&p," learning=",s.learning);cj1_field(&p," period_lo=",s.period_lo);cj1_field(&p," period_hi=",s.period_hi);
 for(i=0;i<PBW1_TOTALS;i++)cj1_field(&p,names[i],__atomic_load_n(&g_pbw1_totals[i],__ATOMIC_RELAXED));
 pbw2_window(&p);
 *p=0;m109_atomic_line(line);
 done:__atomic_store_n(&g_pbw1_report_lock,0,__ATOMIC_RELEASE);
}
/* Test-only probe export is appended by build_a1.py; production adds none.
 * 0select,1publish,2context,3signatures,4install,5selectorwrap,6publisherwrap,
 * 7observe,8base,9attempted,10installedmask,11error,12enabled,13continuation,
 * 14nativegetter,15totals,16reportlock,17started,18tick,19protect,20flush,
 * 21query,22log,23onlinehost,24dedicatedadvert,25snapshot,26sizeofstate,
 * 27sizeof totals,28eligible_state,29native fallback,30candidate budget. */
static DWORD pbw1_probe_address(DWORD i){
 static const void*p[]={pbw1_select,pbw1_publish,pbw1_context,pbw1_signatures,pbw1_install_hooks,
  pbw1_selector_wrap,pbw1_publisher_wrap,pbw1_observe,&g_fov_base,&g_pbw1_attempted,
  &g_pbw1_installed,&g_pbw1_error,&g_pbw1_enabled,&g_pbw1_selector_cont,&g_pbw1_getter,
  &g_pbw1_totals,&g_pbw1_report_lock,&g_pbw1_started,&g_pbw1_tick,&pVirtualProtect,
  &g_guide72_flush,&pVirtualQuery,m109_atomic_line,&g_online_host_active,&g_dedicated_advert_active,pbw1_snapshot};
 if(i<26)return(DWORD)(ULONG_PTR)p[i];if(i==26)return sizeof(PBW1_STATE);
 if(i==27)return PBW1_TOTALS;if(i==28)return(DWORD)(ULONG_PTR)pbw1_eligible_state;
 if(i==29)return PBW1_NATIVE_FALLBACK;if(i==30)return PBW1_BUDGET;return 0;
}
