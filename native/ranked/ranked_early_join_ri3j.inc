/* RI3j observation only. Native AuthorizeJoinRequest capacity precheck.
 * Retail string at RVA B351E0 identifies used/requested/reserved/allowed.
 * Hook precedes the two native additions; all state and arithmetic retained.
 */
static DWORD g_ri3j_base,g_ri3j_cont,g_ri3j_logs,g_ri3j_attempted;
static void CDECL ri3j_capture(const DWORD *regs){
 DWORD sp,used,requested,reserved,allowed,total;char line[384],*q=line;
 if(!g_dedicated_advert_active)return;
 sp=regs[3]+4;
 if(!guide72_range(sp,0x3c,0))return;
 used=regs[0];requested=regs[4];reserved=*(DWORD*)(ULONG_PTR)(sp+0x14);allowed=regs[7];
 reserved=ri3l_reconcile(regs[1],sp,used,reserved,allowed);
 reserved=ri4a_retry(regs[1],regs[2],sp,used,requested,reserved,allowed);
 if(g_ri3j_logs>=256)return; /* Logging caps must not disable reconciliation. */
 ri3k_snapshot("EARLY",regs[1],regs[2],regs[2]+0x1e0);
 total=used+requested+reserved; /* Match native 32-bit unsigned arithmetic. */
 q=m109_cat(q,"RI3J EARLY_CAPACITY tick=");q=m109_hex(q,pGetTickCount?pGetTickCount():0);
 q=m109_cat(q," owner=");q=m109_hex(q,regs[1]);
 q=m109_cat(q," message=");q=m109_hex(q,regs[2]);
 q=m109_cat(q," used=");q=m109_hex(q,used);
 q=m109_cat(q," requested=");q=m109_hex(q,requested);
 q=m109_cat(q," reserved=");q=m109_hex(q,reserved);
 q=m109_cat(q," allowed=");q=m109_hex(q,allowed);
 q=m109_cat(q," total=");q=m109_hex(q,total);
 q=m109_cat(q," would_reject=");q=m109_hex(q,total>allowed?1:0);
 *q=0;g_ri3j_logs++;m109_atomic_line(line);
}
__declspec(naked) static void ri3j_wrap(void){__asm{
 pushfd
 pushad
 mov ebp,esp
 sub esp,220h
 and esp,0FFFFFFF0h
 fxsave [esp]
 sub esp,0Ch
 push ebp
 call ri3j_capture
 add esp,10h
 fxrstor [esp]
 mov esp,ebp
 popad
 popfd
 /* Replay original six bytes, including original flag effects. */
 add edi,ebx
 add edi,dword ptr [esp+14h]
 jmp dword ptr [g_ri3j_cont]
}}
static int ri3j_signatures(DWORD b){
 static const BYTE site[]={0x03,0xfb,0x03,0x7c,0x24,0x14,0x3b,0xf8,0x0f,0x86,0xc7,0,0,0};
 return b&&dsr1_bytes(b+0x24a82f,site,sizeof(site));
}
static void ri3j_install(void){
 DWORD b;BYTE patch[6];
 if(g_ri3j_attempted||!g_dedicated_advert_active)return;g_ri3j_attempted=1;
 b=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");
 if(!pVirtualProtect||!g_guide72_flush||!ri3j_signatures(b)){
  m109_atomic_line("RI3J NOT_INSTALLED signature/API mismatch");return;
 }
 g_ri3j_base=b;g_ri3j_cont=b+0x24a835;
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)ri3j_wrap-(b+0x24a834);patch[5]=0x90;
 if(!guide72_patch(b+0x24a82f,patch,6)){
  m109_atomic_line("RI3J NOT_INSTALLED protection failed");return;
 }
 m109_atomic_line("RI3J INSTALLED early join capacity observer; no decisions changed");
}
