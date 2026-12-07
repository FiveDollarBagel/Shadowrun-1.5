/* LJ1: bounded read-only observation of the native conduit state setter.
 * No network sends, heap allocation, file IO, waits or native writes here.
 * Hook entry owns the live ECX conduit. The two decoded caller stacks are
 * checked against exact native signatures before installation. Identifier
 * fingerprints are correlation aids, not authentication or unique IDs.
 */
#define LJ1_ROWS 64
#define LJ1_FIELDS 24
typedef struct {DWORD v[LJ1_FIELDS];} LJ1_ROW;
static LJ1_ROW g_lj1_rows[LJ1_ROWS],g_lj1_report[LJ1_ROWS];
static volatile DWORD g_lj1_lock,g_lj1_report_lock,g_lj1_dropped;
static DWORD g_lj1_used,g_lj1_seq,g_lj1_attempted,g_lj1_installed,g_lj1_error;
static DWORD g_lj1_cont,g_lj1_started,g_lj1_tick;
static DWORD lj1_word(DWORD a){return *(DWORD*)(ULONG_PTR)a;}
static DWORD lj1_fingerprint(DWORD lo,DWORD hi){
 DWORD h=2166136261u,i;
 for(i=0;i<4;i++){h=(h^(lo&255))*16777619u;lo>>=8;}
 for(i=0;i<4;i++){h=(h^(hi&255))*16777619u;hi>>=8;}
 return h;
}
static void CDECL lj1_capture(DWORD*saved){
 DWORD c=saved[6],caller=saved[9]-g_fov_base,cause=0,i;
 DWORD o=g_fov_base+0x153e520,lo,hi,rl,rh,mask=0;LJ1_ROW*r;
 if(!g_fov_base||!c||lj1_word(c)!=g_fov_base+0xb392a8||lj1_word(o)!=g_fov_base+0xb3b784){__atomic_fetch_add(&g_lj1_dropped,1,__ATOMIC_RELAXED);return;}
 if(__atomic_exchange_n(&g_lj1_lock,1,__ATOMIC_ACQUIRE)){__atomic_fetch_add(&g_lj1_dropped,1,__ATOMIC_RELAXED);return;}
 if(g_lj1_used>=LJ1_ROWS){__atomic_fetch_add(&g_lj1_dropped,1,__ATOMIC_RELAXED);goto done;}
 switch(caller){case 0x26dc20:cause=1;break;case 0x26dd3e:cause=2;break;case 0x26f4a5:cause=3;break;case 0x26f8a1:cause=4;break;case 0x26fa3c:cause=5;break;}
 r=&g_lj1_rows[g_lj1_used++];for(i=0;i<LJ1_FIELDS;i++)r->v[i]=0;
 r->v[0]=++g_lj1_seq;r->v[1]=pGetTickCount?pGetTickCount():0;r->v[2]=c;r->v[3]=caller;
 r->v[4]=lj1_word(c+0x170);r->v[5]=saved[10];r->v[6]=cause;r->v[7]=lj1_word(c+0x178);
 lo=lj1_word(c+0x1a8);hi=lj1_word(c+0x1ac);rl=lj1_word(c+0x1b0);rh=lj1_word(c+0x1b4);
 r->v[10]=lj1_fingerprint(lo,hi);r->v[11]=lj1_fingerprint(rl,rh);
 /* PUSHFD/PUSHAD saved[9] is entry return, [10] state argument.
  * Receiver ESP before push state/call is &saved[11]. */
 if(cause==4||cause==5){
  r->v[8]=saved[19];mask=1;
  if(lo==saved[21]&&hi==saved[22])mask|=2;
  if(rl==saved[23]&&rh==saved[24])mask|=4;
  if(r->v[7]==saved[19])mask|=8;
  r->v[12]=lj1_fingerprint(saved[21],saved[22]);r->v[13]=lj1_fingerprint(saved[23],saved[24]);
 }
 r->v[9]=mask;r->v[14]=lj1_word(o+0x68);r->v[15]=*(BYTE*)(ULONG_PTR)(o+0xaf8);
 r->v[16]=lj1_word(c+0x158);r->v[17]=lj1_word(c+0x608);r->v[18]=lj1_word(c+0x610);r->v[19]=lj1_word(c+0x1738);
 r->v[20]=(lj1_word(c+0x17b4)-lj1_word(c+0x17b8))&0xfff;r->v[21]=*(BYTE*)(ULONG_PTR)(c+0x97f8);
 r->v[22]=lj1_word(c+0x60c);r->v[23]=lj1_word(c+0x173c);
 done:__atomic_store_n(&g_lj1_lock,0,__ATOMIC_RELEASE);
}
__declspec(naked) static void lj1_wrap(void){__asm{
 _emit 0x0f
 _emit 0x1f
 _emit 0x40
 _emit 0x51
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
 call lj1_capture
 add esp,4
 mov eax,[esp+200h]
 mov fs:[34h],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 push ebp
 mov ebp,esp
 and esp,0fffffff8h
 jmp dword ptr [g_lj1_cont]
}}
static int lj1_signatures(void){
 DWORD b=g_fov_base;
 static const BYTE s0[]={0x55,0x8b,0xec,0x83,0xe4,0xf8,0x6a,0xff};
 static const BYTE s1[]={0x64,0xa1,0x00,0x00,0x00,0x00,0x50,0x83,0xec,0x28,0x53,0x56,0x57};
 static const BYTE s2[]={0x81,0xec,0x9c,0x00,0x00,0x00};
 static const BYTE s3[]={0x53,0x55,0x56,0x57};
 static const BYTE s4[]={0x8b,0x4c,0x24,0x28,0x3b,0x8e,0xa8,0x01,0x00,0x00,0x0f,0x85,0x05,0x03,0x00,0x00,0x8b,0x54,0x24,0x2c,0x3b,0x96,0xac,0x01,0x00,0x00,0x0f,0x85,0xf5,0x02,0x00,0x00};
 static const BYTE s5[]={0x8b,0x54,0x24,0x28,0x3b,0x96,0xa8,0x01,0x00,0x00,0x0f,0x85,0xca,0x00,0x00,0x00,0x8b,0x44,0x24,0x2c,0x3b,0x86,0xac,0x01,0x00,0x00,0x0f,0x85,0xba,0x00,0x00,0x00,0x8b,0x4c,0x24,0x30,0x3b,0x8e,0xb0,0x01,0x00,0x00,0x0f,0x85,0xaa,0x00,0x00,0x00,0x8b,0x54,0x24,0x34,0x3b,0x96,0xb4,0x01,0x00,0x00,0x0f,0x85,0x9a,0x00,0x00,0x00};
 static const BYTE s6[]={0x8b,0x44,0x24,0x20,0x3b,0x86,0x78,0x01,0x00,0x00,0x75,0x0e,0x6a,0x01,0x8b,0xce,0xe8,0x54,0xdd,0xff,0xff,0xe9,0xa0,0x00,0x00,0x00};
 static const BYTE s7[]={0xe8,0x70,0xfb,0xff,0xff};
 static const BYTE s8[]={0xe8,0x52,0xfa,0xff,0xff};
 static const BYTE s9[]={0xe8,0xeb,0xe2,0xff,0xff};
 static const BYTE s10[]={0x6a,0x02,0x8b,0xce,0xe8,0xef,0xde,0xff,0xff};
 if(!b)return 0;
 if(!guide72_signature(b+0x26d790,s0,sizeof(s0)))return 0;
 if(!guide72_signature(b+0x26d79d,s1,sizeof(s1)))return 0;
 if(!guide72_signature(b+0x26f4ce,s2,sizeof(s2)))return 0;
 if(!guide72_signature(b+0x26f4e2,s3,sizeof(s3)))return 0;
 if(!guide72_signature(b+0x26f7cc,s4,sizeof(s4)))return 0;
 if(!guide72_signature(b+0x26f8b5,s5,sizeof(s5)))return 0;
 if(!guide72_signature(b+0x26fa27,s6,sizeof(s6)))return 0;
 if(!guide72_signature(b+0x26dc1b,s7,sizeof(s7)))return 0;
 if(!guide72_signature(b+0x26dd39,s8,sizeof(s8)))return 0;
 if(!guide72_signature(b+0x26f4a0,s9,sizeof(s9)))return 0;
 if(!guide72_signature(b+0x26f898,s10,sizeof(s10)))return 0;
 return lj1_word(b+0x26d799)==b+0xa462b8;
}
static int lj1_install_hooks(void){
 BYTE saved[6],patch[6];DWORD a=g_fov_base+0x26d790,old,tmp,i,mask=0;int ok;
 if(g_lj1_attempted)return g_lj1_installed&&!g_lj1_error;
 g_lj1_attempted=1;
 if(!pVirtualProtect||!g_guide72_flush||!lj1_signatures()){g_lj1_error=1;return 0;}
 for(i=0;i<6;i++){saved[i]=((BYTE*)(ULONG_PTR)a)[i];patch[i]=0x90;}
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)lj1_wrap-(a+5);
 g_lj1_cont=a+6;
 if(!pVirtualProtect((void*)(ULONG_PTR)a,6,0x40,&old)){g_lj1_error=2;return 0;}
 for(i=0;i<6;i++)((BYTE*)(ULONG_PTR)a)[i]=patch[i];mask=1;
 ok=g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffff,(void*)(ULONG_PTR)a,6);
 if(!pVirtualProtect((void*)(ULONG_PTR)a,6,old,&tmp))ok=0;
 if(!ok){
  g_lj1_error=3;
  if(!pVirtualProtect((void*)(ULONG_PTR)a,6,0x40,&tmp))g_lj1_error=4;
  else{
   for(i=0;i<6;i++)((BYTE*)(ULONG_PTR)a)[i]=saved[i];
   ok=g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffff,(void*)(ULONG_PTR)a,6);
   if(!pVirtualProtect((void*)(ULONG_PTR)a,6,old,&tmp))ok=0;
   if(ok)mask=0;else g_lj1_error=4;
  }
 }
 g_lj1_installed=mask;return mask&&!g_lj1_error;
}
static void lj1_install(void){
 char line[180],*p;int ok=lj1_install_hooks();p=m109_cat(line,ok?"LJ1 READY":"LJ1 INSTALL_FAILED");
 cj1_field(&p," hooks=",g_lj1_installed);cj1_field(&p," error=",g_lj1_error);*p=0;m109_atomic_line(line);
}
static void lj1_observe(DWORD now){
 static const char*names[LJ1_FIELDS]={" seq="," tick="," conduit="," caller_rva="," from="," to="," cause="," start="," in_start="," equal="," local_tag="," remote_tag="," echo_tag="," incoming_tag="," phase="," host="," vip="," next_lo="," oldest_lo="," ack_lo="," queued="," pipe_active="," next_hi="," ack_hi="};
 DWORD i,j,n;char line[900],*p;
 if(!g_lj1_attempted||__atomic_exchange_n(&g_lj1_report_lock,1,__ATOMIC_ACQUIRE))return;
 if(g_lj1_started&&(DWORD)(now-g_lj1_tick)<1000)goto done;
 if(__atomic_exchange_n(&g_lj1_lock,1,__ATOMIC_ACQUIRE))goto done;
 g_lj1_started=1;g_lj1_tick=now;n=g_lj1_used;
 for(i=0;i<n;i++)for(j=0;j<LJ1_FIELDS;j++)g_lj1_report[i].v[j]=g_lj1_rows[i].v[j];
 g_lj1_used=0;__atomic_store_n(&g_lj1_lock,0,__ATOMIC_RELEASE);
 for(i=0;i<n;i++){
  p=m109_cat(line,"LJ1 STATE");for(j=0;j<LJ1_FIELDS;j++)cj1_field(&p,names[j],g_lj1_report[i].v[j]);*p=0;m109_atomic_line(line);
 }
 if(n){p=m109_cat(line,"LJ1 TOTAL");cj1_field(&p," report_tick=",now);cj1_field(&p," dropped=",__atomic_load_n(&g_lj1_dropped,__ATOMIC_RELAXED));*p=0;m109_atomic_line(line);}
 done:__atomic_store_n(&g_lj1_report_lock,0,__ATOMIC_RELEASE);
}
static DWORD lj1_probe_address(DWORD i){
 static const void*p[]={lj1_capture,lj1_wrap,lj1_signatures,lj1_install_hooks,lj1_observe,&g_fov_base,&g_lj1_lock,&g_lj1_report_lock,&g_lj1_dropped,&g_lj1_used,&g_lj1_rows,&g_lj1_seq,&g_lj1_attempted,&g_lj1_installed,&g_lj1_error,&g_lj1_cont,&pGetTickCount,&pVirtualProtect,&g_guide72_flush,m109_atomic_line,&pVirtualQuery};
 return i<21?(DWORD)(ULONG_PTR)p[i]:i==21?sizeof(LJ1_ROW):i==22?LJ1_ROWS:0;
}
