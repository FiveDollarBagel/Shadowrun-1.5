/* RI3h observation only: native reserve-slots entry calculations and result.
 * RVA 24A0C0 is identified by the retail reservation-count diagnostic string.
 * No counters, return values, reservations or admission policies are changed.
 */
static DWORD g_ri3h_base,g_ri3h_enter_cont,g_ri3h_exit_cont,g_ri3h_global;
static DWORD g_ri3h_installed,g_ri3h_attempted,g_ri3h_logs;
static void CDECL ri3h_capture(DWORD stage,const DWORD *regs){
 DWORD sp,request,caller;char line[384],*q=line;
 if(!g_dedicated_advert_active||g_ri3h_logs>=256)return;
 /* pushfd then pushad: saved ESP points at flags, so native ESP is +4. */
 sp=regs[3]+4;
 if(!guide72_range(sp,0xb8,0))return;
 request=*(DWORD*)(ULONG_PTR)(sp+0xb0);
 if(!request)return; /* Availability-only polls must not exhaust capture. */
 if(!stage)ri3k_snapshot("RESERVE",regs[1],0,*(DWORD*)(ULONG_PTR)(sp+0xb4));
 caller=*(DWORD*)(ULONG_PTR)(sp+0xac);
 q=m109_cat(q,stage?"RI3H RESERVE_RESULT tick=":"RI3H RESERVE_CHECK tick=");
 q=m109_hex(q,pGetTickCount?pGetTickCount():0);
 q=m109_cat(q," caller_rva=");q=m109_hex(q,caller>=g_ri3h_base?caller-g_ri3h_base:0);
 q=m109_cat(q," request=");q=m109_hex(q,request);
 q=m109_cat(q," key_object=");q=m109_hex(q,*(DWORD*)(ULONG_PTR)(sp+0xb4));
 if(!stage){
  q=m109_cat(q," owner=");q=m109_hex(q,regs[1]); /* ESI: native session object */
  q=m109_cat(q," used=");q=m109_hex(q,*(DWORD*)(ULONG_PTR)(sp+0x18));
  q=m109_cat(q," reserved=");q=m109_hex(q,regs[4]); /* EBX */
  q=m109_cat(q," allowed=");q=m109_hex(q,regs[7]); /* EAX */
 }else{
  q=m109_cat(q," accepted=");q=m109_hex(q,regs[7]&255UL);
 }
 *q=0;g_ri3h_logs++;m109_atomic_line(line);
}
__declspec(naked) static void ri3h_enter_wrap(void){__asm{
 pushfd
 pushad
 mov ebp,esp
 sub esp,220h
 and esp,0FFFFFFF0h
 fxsave [esp]
 sub esp,10h
 push ebp
 push 0
 call ri3h_capture
 add esp,18h
 fxrstor [esp]
 mov esp,ebp
 popad
 popfd
 /* Replay mov edi,[absolute native logging singleton]. Preserve EAX. */
 push eax
 mov eax,dword ptr [g_ri3h_global]
 mov edi,dword ptr [eax]
 pop eax
 jmp dword ptr [g_ri3h_enter_cont]
}}
__declspec(naked) static void ri3h_exit_wrap(void){__asm{
 pushfd
 pushad
 mov ebp,esp
 sub esp,220h
 and esp,0FFFFFFF0h
 fxsave [esp]
 sub esp,10h
 push ebp
 push 1
 call ri3h_capture
 add esp,18h
 fxrstor [esp]
 mov esp,ebp
 popad
 popfd
 mov ecx,dword ptr [esp+0A0h]
 jmp dword ptr [g_ri3h_exit_cont]
}}
static int ri3h_signatures(DWORD b){
 static const BYTE entry[]={0x8b,0x3d};
 static const BYTE exitbytes[]={0x8b,0x8c,0x24,0xa0,0,0,0,0x64,0x89,0x0d,0,0,0,0};
 static const BYTE counts[]={0x89,0x4c,0x24,0x18,0x8b,0xce,0xe8,0x17,0xff,0xff,0xff,0x8b,0x16,0x8b,0xd8};
 return b&&dsr1_bytes(b+0x24a118,entry,2)&&
  guide72_range(b+0x24a11a,4,0)&&*(DWORD*)(ULONG_PTR)(b+0x24a11a)==b+0x113d3c8&&
  dsr1_bytes(b+0x24a0fe,counts,sizeof(counts))&&dsr1_bytes(b+0x24a655,exitbytes,sizeof(exitbytes));
}
static void ri3h_install(void){
 DWORD b;BYTE enter[6],leave[7];
 if(g_ri3h_attempted||!g_dedicated_advert_active)return;g_ri3h_attempted=1;
 b=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");
 if(!pVirtualProtect||!g_guide72_flush||!ri3h_signatures(b)){
  m109_atomic_line("RI3H NOT_INSTALLED signature/API mismatch");return;
 }
 g_ri3h_base=b;g_ri3h_global=b+0x113d3c8;
 g_ri3h_enter_cont=b+0x24a11e;g_ri3h_exit_cont=b+0x24a65c;
 enter[0]=0xe9;*(DWORD*)(enter+1)=(DWORD)(ULONG_PTR)ri3h_enter_wrap-(b+0x24a11d);enter[5]=0x90;
 leave[0]=0xe9;*(DWORD*)(leave+1)=(DWORD)(ULONG_PTR)ri3h_exit_wrap-(b+0x24a65a);leave[5]=leave[6]=0x90;
 if(!guide72_patch(b+0x24a118,enter,6)||!guide72_patch(b+0x24a655,leave,7)){
  m109_atomic_line("RI3H INCOMPLETE protection failed; observation may be partial");return;
 }
 g_ri3h_installed=1;m109_atomic_line("RI3H INSTALLED native reservation counts/results observer; no decisions changed");
}
