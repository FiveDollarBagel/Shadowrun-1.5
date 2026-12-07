/* RR1: preserve the active adapter's refresh rate for native fullscreen.
 * Startup requests 0 Hz (driver default); settings resets select <=85 Hz.
 * Adjust only FullScreen_RefreshRateInHz, after each native writer. This sits
 * before the native D3D9 calls and works with either DXVK or Windows D3D9.
 * Adapter zero is verified at all native create/reset/enumeration call sites.
 */
typedef struct {DWORD width,height,hz,format;} RR1_MODE;
typedef LONG (STDCALL *RR1_GET_MODE)(void*,UINT,RR1_MODE*);
typedef UINT (STDCALL *RR1_MODE_COUNT)(void*,UINT,DWORD);
typedef LONG (STDCALL *RR1_ENUM_MODE)(void*,UINT,DWORD,UINT,RR1_MODE*);
static DWORD g_rr1_installed,g_rr1_d3d_slot,g_rr1_create_cont,g_rr1_reset_cont,g_rr1_vsync;
static DWORD g_rr1_logs;
static void rr1_log(DWORD *pp,DWORD stage,DWORD old,DWORD desktop,const char *result){
 char line[256],v[16],*q=line;
 if(g_rr1_logs++>=24)return;
 q=m109_cat(q,stage?"RR1 RESET":"RR1 CREATE");
 q=m109_cat(q," width=");u32dec(v,pp[0]);q=m109_cat(q,v);
 q=m109_cat(q," height=");u32dec(v,pp[1]);q=m109_cat(q,v);
 q=m109_cat(q," requested_hz=");u32dec(v,old);q=m109_cat(q,v);
 q=m109_cat(q," desktop_hz=");u32dec(v,desktop);q=m109_cat(q,v);
 q=m109_cat(q," applied_hz=");u32dec(v,pp[12]);q=m109_cat(q,v);
 if(g_rr1_vsync && guide72_range(g_rr1_vsync,1,0))
  q=m109_cat(q,*(BYTE*)(ULONG_PTR)g_rr1_vsync?" vsync_requested=on":" vsync_requested=off");
 q=m109_cat(q," result=");q=m109_cat(q,result);*q=0;append_line(line);
}
static void CDECL rr1_prepare(DWORD *pp,DWORD stage){
 DWORD obj,vt,old,n,i,format;RR1_MODE desktop={0,0,0,0},mode;
 RR1_GET_MODE get;RR1_MODE_COUNT count;RR1_ENUM_MODE enumerate;
 if(!g_rr1_installed||!guide72_range((DWORD)(ULONG_PTR)pp,56,1))return;
 old=pp[12];
 if(pp[8]){rr1_log(pp,stage,old,0,"windowed_unchanged");return;}
 if(!guide72_range(g_rr1_d3d_slot,4,0))return;
 obj=*(DWORD*)(ULONG_PTR)g_rr1_d3d_slot;if(!guide72_range(obj,4,0))return;
 vt=*(DWORD*)(ULONG_PTR)obj;if(!guide72_range(vt,36,0))return;
 count=(RR1_MODE_COUNT)(ULONG_PTR)*(DWORD*)(ULONG_PTR)(vt+24);
 enumerate=(RR1_ENUM_MODE)(ULONG_PTR)*(DWORD*)(ULONG_PTR)(vt+28);
 get=(RR1_GET_MODE)(ULONG_PTR)*(DWORD*)(ULONG_PTR)(vt+32);
 if(!get||!count||!enumerate)return;
 if(get((void*)(ULONG_PTR)obj,0,&desktop)<0||desktop.hz<=1||desktop.hz>10000){
  rr1_log(pp,stage,old,desktop.hz,"desktop_query_failed");return;
 }
 /* Native startup converts X8R8G8B8 desktop format 22 to A8R8G8B8 backbuffer
    format 21. Enumerate scanout modes as X8; alpha does not affect scanout. */
 format=pp[2]==21?22:pp[2];
 n=count((void*)(ULONG_PTR)obj,0,format);
 if(!n||n>16384){rr1_log(pp,stage,old,desktop.hz,"no_supported_modes");return;}
 for(i=0;i<n;i++){
  if(enumerate((void*)(ULONG_PTR)obj,0,format,i,&mode)<0)continue;
  if(mode.width==pp[0]&&mode.height==pp[1]&&mode.hz==desktop.hz){
   pp[12]=desktop.hz;rr1_log(pp,stage,old,desktop.hz,"desktop_rate_matched");return;
  }
 }
 /* Never invent a mode or alter the user's resolution. Keep the native
    fallback when this resolution cannot use the desktop's refresh rate. */
 rr1_log(pp,stage,old,desktop.hz,"rate_unavailable_at_resolution");
}
__declspec(naked) static void rr1_create_wrap(void){__asm{
 mov [eax+64h],ebx
 pushfd
 pushad
 mov ebx,esp
 sub esp,210h
 and esp,0fffffff0h
 fxsave [esp]
 fninit
 cld
 add eax,34h
 push 0
 push eax
 call rr1_prepare
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 push eax
 mov eax,dword ptr [g_rr1_vsync]
 mov cl,byte ptr [eax]
 pop eax
 jmp dword ptr [g_rr1_create_cont]
}}
__declspec(naked) static void rr1_reset_wrap(void){__asm{
 mov edx,[esp+4]
 mov [ecx+64h],edx
 pushfd
 pushad
 mov ebx,esp
 sub esp,210h
 and esp,0fffffff0h
 fxsave [esp]
 fninit
 cld
 lea eax,[ecx+34h]
 push 1
 push eax
 call rr1_prepare
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jmp dword ptr [g_rr1_reset_cont]
}}
static int rr1_apply(BYTE *base,PFN_VirtualProtect protect,MU1_FLUSH flush){
 static const BYTE create_sig[]={0x89,0x58,0x64,0x8a,0x0d};
 static const BYTE reset_sig[]={0x8b,0x54,0x24,0x04,0x89,0x51,0x64};
 static const BYTE hal_sig[]={0x6a,0x01,0x53,0x50,0xff,0xd2};
 DWORD i,old[2],tmp;BYTE saved[2][9];
 const DWORD rva[2]={0x27907b,0x2786cb},len[2]={9,7};
 const void *wrap[2]={rr1_create_wrap,rr1_reset_wrap};
 if(g_rr1_installed)return 1;
 if(!base||!protect||!flush)return -1;
 if(!guide72_range((DWORD)(ULONG_PTR)base+0x27907b,9,0)||
    !guide72_range((DWORD)(ULONG_PTR)base+0x2786cb,7,0)||
    !guide72_range((DWORD)(ULONG_PTR)base+0xe79744,4,0))return -2;
 for(i=0;i<sizeof(create_sig);i++)if(base[0x27907b+i]!=create_sig[i])return -2;
 for(i=0;i<sizeof(reset_sig);i++)if(base[0x2786cb+i]!=reset_sig[i])return -2;
 for(i=0;i<sizeof(hal_sig);i++)if(base[0x27912d+i]!=hal_sig[i])return -2;
 if(*(DWORD*)(base+0x279080)!=(DWORD)(ULONG_PTR)(base+0xcfcec0)||
    *(DWORD*)(base+0x279113)!=(DWORD)(ULONG_PTR)(base+0xe79744)||
    *(DWORD*)(base+0x278621)!=(DWORD)(ULONG_PTR)(base+0xe79744))return -2;
 if(!protect(base+0x278000,0x1000,0x40,&old[0]))return -3;
 if(!protect(base+0x279000,0x1000,0x40,&old[1])){
  protect(base+0x278000,0x1000,old[0],&tmp);return -3;
 }
 g_rr1_d3d_slot=(DWORD)(ULONG_PTR)base+0xe79744;
 g_rr1_vsync=(DWORD)(ULONG_PTR)base+0xcfcec0;
 g_rr1_create_cont=(DWORD)(ULONG_PTR)base+0x279084;
 g_rr1_reset_cont=(DWORD)(ULONG_PTR)base+0x2786d2;
 for(i=0;i<2;i++){
  DWORD j;BYTE*q=base+rva[i];for(j=0;j<len[i];j++)saved[i][j]=q[j];
  q[0]=0xe9;*(DWORD*)(q+1)=(DWORD)(ULONG_PTR)wrap[i]-(DWORD)(ULONG_PTR)(q+5);
  for(j=5;j<len[i];j++)q[j]=0x90;
 }
 if(!flush((HANDLE)(ULONG_PTR)0xffffffff,base+0x278000,0x2000)){
  for(i=0;i<2;i++){DWORD j;for(j=0;j<len[i];j++)base[rva[i]+j]=saved[i][j];}
  flush((HANDLE)(ULONG_PTR)0xffffffff,base+0x278000,0x2000);
  protect(base+0x279000,0x1000,old[1],&tmp);protect(base+0x278000,0x1000,old[0],&tmp);return -4;
 }
 protect(base+0x279000,0x1000,old[1],&tmp);protect(base+0x278000,0x1000,old[0],&tmp);
 g_rr1_installed=1;return 1;
}
/* Native Present already uses interval ONE for VSync. Skip its separate
 * 1/30-second simulation-loop wait. The signed-counter timing path and
 * the Direct3D presentation parameters still run their original code. */
static int vsync_refresh_pacing(BYTE *base,PFN_VirtualProtect protect,MU1_FLUSH flush){
 static const BYTE suffix[]={0x75,0x0a,0x39,0x5c,0x24,0x1c,0x0f,0x8d,0xa3,0,0,0};
 BYTE *branch=base+0x6c8f;
 DWORD old,tmp,i;
 if(!guide72_range((DWORD)(ULONG_PTR)(branch-6),18,0)) return 0;
 if(branch[-6]!=0x38 || branch[-5]!=0x1d ||
    *(DWORD*)(branch-4)!=(DWORD)(ULONG_PTR)(base+0xcfcec0)) return 0;
 for(i=0;i<sizeof(suffix);i++) if(branch[i]!=suffix[i]) return 0;
 if(!protect(branch,2,0x40,&old)) return 0;
 branch[0]=0x90;branch[1]=0x90;
 if(!flush((HANDLE)(ULONG_PTR)0xffffffff,branch,2)){
  branch[0]=0x75;branch[1]=0x0a;
  flush((HANDLE)(ULONG_PTR)0xffffffff,branch,2);
  protect(branch,2,old,&tmp);return 0;
 }
 protect(branch,2,old,&tmp);return 1;
}
static void rr1_install(void){
 HMODULE k;MU1_FLUSH flush;BYTE*base;int result;
 if(g_rr1_installed)return;
 if(!pGetProcAddress&&!init_kernel())return;
 k=find_module("kernel32.dll");if(!k)return;
 flush=(MU1_FLUSH)pGetProcAddress(k,"FlushInstructionCache");
 base=*(BYTE**)((BYTE*)get_peb()+8);
 result=rr1_apply(base,pVirtualProtect,flush);
 if(result==1) append_line(vsync_refresh_pacing(base,pVirtualProtect,flush) ? "RR1 VSync display pacing active" : "RR1 VSync timing signature or protection failed");
 append_line(result==1?"RR1 installed: supported desktop Hz preserved at fullscreen creation/reset; windowed unchanged":"RR1 disabled: native signatures or memory API unavailable");
}
