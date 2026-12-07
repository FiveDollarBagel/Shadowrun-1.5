/* HC1: observe the native PartyHostTooMany comparison. No capacity, roster,
 * reservations, bandwidth, UI decision or network state is modified.
 * RVA 2CD95 has EBP=used players and EAX=live capacity. Native 631550 has
 * already taken its roster lock. Capture fixed image-owned fields only;
 * holder is an identity value, never dereferenced. Disk logging is deferred
 * until the frame observer, outside this native locked section.
 */
#define HC1_ROWS 64
#define HC1_FIELDS 16
typedef struct {DWORD v[HC1_FIELDS];} HC1_ROW;
static HC1_ROW g_hc1_rows[HC1_ROWS],g_hc1_report[HC1_ROWS];
static volatile DWORD g_hc1_lock,g_hc1_report_lock,g_hc1_dropped;
static DWORD g_hc1_used,g_hc1_seq,g_hc1_attempted,g_hc1_installed,g_hc1_error;
static DWORD g_hc1_allowed,g_hc1_rejected,g_hc1_started,g_hc1_tick;
static DWORD hc1_word(DWORD a){return *(DWORD*)(ULONG_PTR)a;}
static void CDECL hc1_capture(DWORD count,DWORD limit){
 DWORD o=g_fov_base+0x153e520,i,total=0;HC1_ROW*r;
 if(!g_fov_base||hc1_word(o)!=g_fov_base+0xb3b784){__atomic_fetch_add(&g_hc1_dropped,1,__ATOMIC_RELAXED);return;}
 if(__atomic_exchange_n(&g_hc1_lock,1,__ATOMIC_ACQUIRE)){__atomic_fetch_add(&g_hc1_dropped,1,__ATOMIC_RELAXED);return;}
 if(g_hc1_used>=HC1_ROWS){__atomic_fetch_add(&g_hc1_dropped,1,__ATOMIC_RELAXED);goto done;}
 r=&g_hc1_rows[g_hc1_used++];
 r->v[0]=++g_hc1_seq;r->v[1]=pGetTickCount?pGetTickCount():0;
 r->v[2]=count;r->v[3]=limit;r->v[4]=count>limit;
 r->v[5]=hc1_word(o+0x68);r->v[6]=hc1_word(o+0x10);r->v[7]=hc1_word(o+0xc);
 r->v[8]=*(BYTE*)(ULONG_PTR)(o+0x1080);r->v[9]=*(BYTE*)(ULONG_PTR)(o+0x1140);
 for(i=0;i<16;i++)total+=hc1_word(o+0x8c+i*0x60);
 r->v[10]=total;r->v[11]=hc1_word(o+0xe28);
 r->v[12]=hc1_word(o+0xe7c);r->v[13]=hc1_word(o+0xe80);
 r->v[14]=hc1_word(o+0xe84);r->v[15]=hc1_word(o+0xef0);
 done:__atomic_store_n(&g_hc1_lock,0,__ATOMIC_RELEASE);
}
__declspec(naked) static void hc1_wrap(void){__asm{
 _emit 0x0f
 _emit 0x1f
 _emit 0x40
 _emit 0x41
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
 push dword ptr [ebx+1ch]
 push dword ptr [ebx+8]
 call hc1_capture
 add esp,8
 mov eax,[esp+200h]
 mov fs:[34h],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 /* Replay both original paths, including PUSH 13 on rejection only. */
 cmp ebp,eax
 jbe allowed
 push 0dh
 jmp dword ptr [g_hc1_rejected]
 allowed:
 jmp dword ptr [g_hc1_allowed]
}}
static int hc1_signatures(void){
 static const BYTE gate[]={0x3b,0xe8,0x76,0x0e,0x6a,0x0d,0x6a,0,0xe8,0x8e,0x28,0x31,0,0x83,0xc4,8,0xeb,0x1e};
 static const BYTE used[]={0x8b,0x81,0x28,0x0e,0,0,0x8b,0x48,8,0x8b,0x81,0xc8,0,0,0,0xc3};
 static const BYTE cap[]={0x0f,0xb6,0x81,0x40,0x11,0,0,0xc3};
 static const BYTE lock[]={0xe8,0xe8,0x47,0x20,0};
 static const BYTE countcall[]={0xe8,0x9d,0x47,0x21,0};
 static const BYTE virtualcall[]={0x8b,0xe8,0x8b,0x42,0x1c};
 DWORD b=g_fov_base;
 if(!b||!guide72_signature(b+0x2cd95,gate,sizeof(gate))||
  !guide72_signature(b+0x241520,used,sizeof(used))||!guide72_signature(b+0x28acc0,cap,sizeof(cap))||
  !guide72_signature(b+0x2cd63,lock,sizeof(lock))||!guide72_signature(b+0x2cd7e,countcall,sizeof(countcall))||
  !guide72_signature(b+0x2cd89,virtualcall,sizeof(virtualcall)))return 0;
 /* Relocated owner immediates and vtable accessor are checked separately. */
 return hc1_word(b+0x2cd7a)==b+0x153e520&&hc1_word(b+0x2cd85)==b+0x153e520&&
  hc1_word(b+0x2cd8f)==b+0x153e520&&hc1_word(b+0xb3b7a0)==b+0x28acc0;
}
static int hc1_install_hooks(void){
 BYTE saved[6],patch[6];DWORD a=g_fov_base+0x2cd95,old,tmp,i,mask=0;int ok;
 if(g_hc1_attempted)return g_hc1_installed&&!g_hc1_error;
 g_hc1_attempted=1;
 if(!pVirtualProtect||!g_guide72_flush||!hc1_signatures()){g_hc1_error=1;return 0;}
 for(i=0;i<6;i++){saved[i]=((BYTE*)(ULONG_PTR)a)[i];patch[i]=0x90;}
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)hc1_wrap-(a+5);
 g_hc1_rejected=a+6;g_hc1_allowed=g_fov_base+0x2cda7;
 if(!pVirtualProtect((void*)(ULONG_PTR)a,6,0x40,&old)){g_hc1_error=2;return 0;}
 for(i=0;i<6;i++)((BYTE*)(ULONG_PTR)a)[i]=patch[i];mask=1;
 ok=g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffff,(void*)(ULONG_PTR)a,6);
 if(!pVirtualProtect((void*)(ULONG_PTR)a,6,old,&tmp))ok=0;
 if(!ok){
  g_hc1_error=3;
  if(!pVirtualProtect((void*)(ULONG_PTR)a,6,0x40,&tmp))g_hc1_error=4;
  else{
   for(i=0;i<6;i++)((BYTE*)(ULONG_PTR)a)[i]=saved[i];
   ok=g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffff,(void*)(ULONG_PTR)a,6);
   if(!pVirtualProtect((void*)(ULONG_PTR)a,6,old,&tmp))ok=0;
   if(ok)mask=0;else g_hc1_error=4;
  }
 }
 g_hc1_installed=mask;return mask&&!g_hc1_error;
}
static void hc1_install(void){
 char line[180],*p;int ok=hc1_install_hooks();p=m109_cat(line,ok?"HC1 READY":"HC1 INSTALL_FAILED");
 cj1_field(&p," hooks=",g_hc1_installed);cj1_field(&p," error=",g_hc1_error);*p=0;m109_atomic_line(line);
}
static void hc1_observe(DWORD now){
 static const char*names[HC1_FIELDS]={" seq="," tick="," used_players="," limit_operand="," rejected="," phase="," match_type="," owner_role="," match_limit="," live_limit="," raw_reserved="," holder="," owner_e7c="," owner_e80="," target_hz="," owner_ef0="};
 DWORD i,j,n;char line[700],*p;
 if(!g_hc1_attempted||__atomic_exchange_n(&g_hc1_report_lock,1,__ATOMIC_ACQUIRE))return;
 if(g_hc1_started&&(DWORD)(now-g_hc1_tick)<250)goto done;
 if(__atomic_exchange_n(&g_hc1_lock,1,__ATOMIC_ACQUIRE))goto done;
 g_hc1_started=1;g_hc1_tick=now;n=g_hc1_used;
 for(i=0;i<n;i++)for(j=0;j<HC1_FIELDS;j++)g_hc1_report[i].v[j]=g_hc1_rows[i].v[j];
 g_hc1_used=0;__atomic_store_n(&g_hc1_lock,0,__ATOMIC_RELEASE);
 for(i=0;i<n;i++){
  p=m109_cat(line,"HC1 CHECK");for(j=0;j<HC1_FIELDS;j++)cj1_field(&p,names[j],g_hc1_report[i].v[j]);*p=0;m109_atomic_line(line);
 }
 if(n){p=m109_cat(line,"HC1 TOTAL");cj1_field(&p," report_tick=",now);cj1_field(&p," dropped=",__atomic_load_n(&g_hc1_dropped,__ATOMIC_RELAXED));*p=0;m109_atomic_line(line);}
 done:__atomic_store_n(&g_hc1_report_lock,0,__ATOMIC_RELEASE);
}
static DWORD hc1_probe_address(DWORD i){
 static const void*p[]={hc1_capture,hc1_wrap,hc1_signatures,hc1_install_hooks,hc1_observe,&g_fov_base,&g_hc1_lock,&g_hc1_report_lock,&g_hc1_dropped,&g_hc1_used,&g_hc1_rows,&g_hc1_seq,&g_hc1_attempted,&g_hc1_installed,&g_hc1_error,&g_hc1_allowed,&g_hc1_rejected,&pGetTickCount,&pVirtualProtect,&g_guide72_flush,m109_atomic_line,&pVirtualQuery};
 return i<22?(DWORD)(ULONG_PTR)p[i]:i==22?sizeof(HC1_ROW):i==23?HC1_ROWS:0;
}
