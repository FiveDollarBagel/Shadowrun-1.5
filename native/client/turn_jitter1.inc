/* TJ1 release: a single zero-yaw sample must not abort a turn animation at
 * 700+ updates/sec. AT2 capture 25012: all 33 snaps follow exactly this case.
 * Hook ONLY the active-turn, same-direction continuation test at 569c7a.
 * Direction reversals already branched away. Hold this decision for at most
 * one 30-Hz interval of unchanged heading; do not alter aim, physics or dt.
 * A 30-Hz zero sample consumes the whole interval and retains native behavior.
 */
typedef BOOL (STDCALL *TJ1_COUNTER)(void*);
static TJ1_COUNTER g_tj1_qpc,g_tj1_qpf;
static int tj1_read(DWORD p,DWORD bytes){return p>=0x10000&&p<=0xffffffffUL-bytes&&guide72_range(p,bytes,0);}
static DWORD tj1_word(DWORD p){return *(DWORD*)(ULONG_PTR)p;}
typedef struct {DWORD pawn,handle,definition,yaw,start[2],last[2];double first_dt;} TJ1_SLOT;
static TJ1_SLOT g_tj1_slots[64];
static volatile DWORD g_tj1_lock;
static DWORD g_tj1_installed,g_tj1_cont,g_tj1_held;
static double g_tj1_frequency;
static const DWORD g_tj1_abs[2]={0xffffffffUL,0x7fffffff};
static double tj1_seconds(const DWORD *a,const DWORD *b){
 return ((double)(LONG)(a[1]-b[1])*4294967296.0+(double)a[0]-(double)b[0])/g_tj1_frequency;
}
static void CDECL tj1_continue(DWORD pawn,DWORD *sample){
 DWORD bits=*sample,clock,now[2],i,chosen=64,oldest=0,handle,definition,yaw;
 double dt,elapsed,change;union {DWORD u;float f;} a,b;TJ1_SLOT *s;
 /* Only the native near-zero stop condition needs changing. */
 a.u=bits;if((bits&0x7fffffffUL)>0x38d1b717UL)return;
 if(!g_tj1_qpc||!(g_tj1_frequency>0)||!tj1_read(pawn,0x3c0))return;
 clock=g_fov_base+0xe6deec;
 if(!tj1_read(clock,4))return;clock=tj1_word(clock);
 if(!tj1_read(clock,0x48))return;dt=*(double*)(ULONG_PTR)(clock+0x40);
 /* Do not extend a nearly complete 30-Hz interval by a whole extra frame. */
 if(!(dt>0&&dt<1.0/30.0-0.001))return;
 yaw=tj1_word(pawn+0x3bc);if((yaw&0x7fffffffUL)>=0x7f800000UL)return;
 handle=tj1_word(pawn+4);definition=tj1_word(pawn+0x1c);
 if(!handle||!g_tj1_qpc(now))return;
 if(__atomic_exchange_n(&g_tj1_lock,1,__ATOMIC_ACQUIRE))return;
 for(i=0;i<64;i++){
  if(g_tj1_slots[i].pawn==pawn){chosen=i;break;}
  if(!g_tj1_slots[i].pawn&&chosen==64)chosen=i;
  if(g_tj1_slots[i].last[1]<g_tj1_slots[oldest].last[1]||
    (g_tj1_slots[i].last[1]==g_tj1_slots[oldest].last[1]&&g_tj1_slots[i].last[0]<g_tj1_slots[oldest].last[0]))oldest=i;
 }
 if(chosen==64)chosen=oldest;s=&g_tj1_slots[chosen];
 a.u=yaw;b.u=s->yaw;change=(double)a.f-(double)b.f;
 if(change>3.1415927410125732)change-=6.2831854820251465;
 else if(change< -3.1415927410125732)change+=6.2831854820251465;
 elapsed=tj1_seconds(now,s->start);
 if(s->pawn!=pawn||s->handle!=handle||s->definition!=definition||elapsed<0||
    change>0.0001||change< -0.0001){
  s->pawn=pawn;s->handle=handle;s->definition=definition;s->yaw=yaw;
  s->start[0]=now[0];s->start[1]=now[1];s->first_dt=dt;elapsed=0;
 }
 s->last[0]=now[0];s->last[1]=now[1];
 if(elapsed+s->first_dt<1.0/30.0){*sample=0x3951b717UL;g_tj1_held++;}
 __atomic_store_n(&g_tj1_lock,0,__ATOMIC_RELEASE);
}
__declspec(naked) static void tj1_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,210h
 and esp,0fffffff0h
 fxsave [esp]
 fninit
 cld
 lea eax,[esp+0a0h] /* low DWORD of saved XMM0; no native memory mutation */
 push eax
 push esi
 call tj1_continue
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 movsd xmm1,qword ptr [g_tj1_abs] /* exact displaced native absolute mask */
 jmp dword ptr [g_tj1_cont]
}}
static int tj1_apply(void){
 static const BYTE start[]={0xf2,0x0f,0x10,0x0d};
 static const BYTE after[]={0x0f,0x5a,0xc0,0x66,0x0f,0x54,0xc1};
 BYTE saved[8],patch[8];DWORD addr=g_fov_base+0x569c7a,old,tmp,i,frequency[2];
 if(g_tj1_installed)return 1;
 if(!g_fov_base||!pVirtualProtect||!g_guide72_flush||!g_tj1_qpc||!g_tj1_qpf)return 0;
 if(!guide72_signature(addr,start,4)||!tj1_read(addr,8)||tj1_word(addr+4)!=g_fov_base+0xb0afb0||
    !guide72_signature(addr+8,after,sizeof(after))||
    !guide72_signature(g_fov_base+0xb0afb0,(const BYTE*)g_tj1_abs,8))return 0;
 if(!g_tj1_qpf(frequency)||(!frequency[0]&&!frequency[1]))return 0;
 g_tj1_frequency=(double)frequency[1]*4294967296.0+(double)frequency[0];
 if(!(g_tj1_frequency>0))return 0;
 for(i=0;i<8;i++){saved[i]=((BYTE*)(ULONG_PTR)addr)[i];patch[i]=0x90;}
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)tj1_wrap-(addr+5);g_tj1_cont=addr+8;
 if(!pVirtualProtect((void*)(ULONG_PTR)addr,8,0x40,&old))return 0;
 for(i=0;i<8;i++)((BYTE*)(ULONG_PTR)addr)[i]=patch[i];
 if(!g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffff,(void*)(ULONG_PTR)addr,8)||
    !pVirtualProtect((void*)(ULONG_PTR)addr,8,old,&tmp)){
  for(i=0;i<8;i++)((BYTE*)(ULONG_PTR)addr)[i]=saved[i];
  g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffff,(void*)(ULONG_PTR)addr,8);
  pVirtualProtect((void*)(ULONG_PTR)addr,8,old,&tmp);return 0;
 }
 g_tj1_installed=1;return 1;
}
static void tj1_install(void){
 HMODULE k=find_module("kernel32.dll");
 if(k&&pGetProcAddress){g_tj1_qpc=(TJ1_COUNTER)pGetProcAddress(k,"QueryPerformanceCounter");g_tj1_qpf=(TJ1_COUNTER)pGetProcAddress(k,"QueryPerformanceFrequency");}
 append_line(tj1_apply()?
 "TJ1 installed: active turn animation bridges sub-30Hz zero-yaw gaps":
 "TJ1 disabled: native signature or timing API unavailable");}
