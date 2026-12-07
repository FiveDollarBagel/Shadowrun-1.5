/* The dedicated state-6 selector increments the zero-based MAPORDER cursor
 * before reading the world. Retain native eligibility checks and advancement. */
static DWORD g_ranked_rotation_continue;
static void CDECL ranked_rotation_start(DWORD owner){
 DWORD i,j,*order=(DWORD*)(ULONG_PTR)(owner+0x258);
 DWORD count=*(DWORD*)(ULONG_PTR)(owner+0x2d8);
 char line[180],*s;
 if(count!=3)goto invalid;
 for(i=0;i<count;i++){
  if(order[i]>=21)goto invalid;
  for(j=0;j<i;j++)if(order[j]==order[i])goto invalid;
 }
 g_series_rotation_owner=owner;
 *(DWORD*)(ULONG_PTR)(owner+0x2dc)=count-1;
 s=m109_cat(line,"RG4 ROTATION bootstrap count=");s=m109_hex(s,count);
 s=m109_cat(s," previous_cursor=");s=m109_hex(s,count-1);
 s=m109_cat(s," first=");s=m109_hex(s,order[0]);
 s=m109_cat(s," second=");s=m109_hex(s,order[1]);
 s=m109_cat(s," third=");s=m109_hex(s,order[2]);*s=0;
 m109_atomic_line(line);
 return;
invalid:
 m109_atomic_line("RG4 ROTATION invalid native three-map order; stopping ranked series");
 rg2_stop();
}
__declspec(naked) static void ranked_rotation_store(void){__asm{
 pushfd
 pushad
 mov ebp,esp
 sub esp,220h
 and esp,0FFFFFFF0h
 fxsave [esp]
 sub esp,0Ch
 push esi
 call ranked_rotation_start
 add esp,10h
 fxrstor [esp]
 mov esp,ebp
 popad
 popfd
 jmp dword ptr [g_ranked_rotation_continue]
}}
static int ranked_rotation_install(DWORD base){
 static const BYTE random_mod[]={0x33,0xd2,0xf7,0xb6,0xd8,2,0,0,0xeb,2,0x33,0xd2};
 static const BYTE cursor_store[]={0x89,0x96,0xdc,2,0,0,0x89,0x7e,0x4c};
 static const BYTE advance[]={0x8b,0x86,0xdc,2,0,0,0x83,0xc0,1,0x33,0xd2,0xf7,0xb6,0xd8,2,0,0};
 static const BYTE lookup[]={0x89,0x96,0xdc,2,0,0,0x8b,0x84,0x96,0x58,2,0,0};
 BYTE jump[6];
 if(!base||!guide72_signature(base+0x2f24ae,random_mod,sizeof(random_mod))||
    !guide72_signature(base+0x2f24cf,cursor_store,sizeof(cursor_store))||
    !guide72_signature(base+0x2ef8b0,advance,sizeof(advance))||
    !guide72_signature(base+0x2ef8cb,lookup,sizeof(lookup)))return 0;
 g_ranked_rotation_continue=base+0x2f24d5;
 jump[0]=0xe9;*(DWORD*)(jump+1)=(DWORD)(ULONG_PTR)ranked_rotation_store-(base+0x2f24d4);
 jump[5]=0x90;
 return guide72_patch(base+0x2f24cf,jump,sizeof(jump));
}
/* XLocatorServerAdvertise happens after the cursor gets initialized. Install
 * at DLL_PROCESS_ATTACH, before the imported DLL returns to the title. */
static int ranked_rotation_attach(void){
 typedef DWORD(STDCALL*ENV)(const char*,char*,DWORD);
 HMODULE k;ENV env;char value[8];DWORD n;
 if(!pGetProcAddress&&!init_kernel())return 0;
 k=find_module("kernel32.dll");
 if(!k||!pGetProcAddress)return 0;
 env=(ENV)pGetProcAddress(k,"GetEnvironmentVariableA");
 if(!env)return 0;
 n=env("SHADOWRUN_RANKED_BO3",value,sizeof(value));
 if(!n)return 1;
 if(n!=1||value[0]!='1'||!ri3_instance_tag()||g_rg3_count<8)return 0;
 n=env("SHADOWRUN_RQ5_PORT",value,sizeof(value));
 if(n!=5||rq5_parse_port(value,n)!=g_rq5_game_port)return 0;
 g_guide72_flush=(GUIDE72_FLUSH_FN)pGetProcAddress(k,"FlushInstructionCache");
 if(!pVirtualProtect||!g_guide72_flush||!ranked_rotation_install(ct_title_base())){
  m109_atomic_line("RG4 ROTATION unsupported bootstrap; refusing ranked series startup");
  return 0;
 }
 return 1;
}
