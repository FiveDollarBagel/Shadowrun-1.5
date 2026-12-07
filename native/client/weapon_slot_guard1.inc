/* WSG1: crash 31A0, native 325773 -> 31EB43 with ECX=0.
 * The slot accessor at 53F0A0 returns NULL for slots >=4 (including the
 * no-weapon sentinel 7). This call site dereferenced it before reaching its
 * existing no-object branch at 32586F. Treat a missing slot pointer as the
 * normal handler exit at 32594E. The no-object branch would otherwise enqueue
 * a pickup with the invalid slot. Valid pointers run the exact native resolver.
 * This does not choose a weapon slot, modify inventory, or alter the global
 * handle resolver. The purchase-specific MP1a policy remains independent.
 */
static DWORD g_wsg1_attempted,g_wsg1_installed,g_wsg1_resolver,g_wsg1_abort;
static volatile DWORD g_wsg1_missing;
__declspec(naked) static void wsg1_resolve_wrap(void){__asm{
 jecxz missing_slot
 jmp dword ptr [g_wsg1_resolver]
 missing_slot:
 lock inc dword ptr [g_wsg1_missing]
 add esp,4 /* remove only this call site's return address */
 xor eax,eax
 jmp dword ptr [g_wsg1_abort]
}}
static void wsg1_install(void){
 static const BYTE caller[]={0x8b,0x54,0x24,0x14,0x52,0x8b,0xcb,0xe8,0x2f,0x99,0x21,0,
  0x8b,0xc8,0xe8,0xc8,0x93,0xff,0xff,0x8b,0xf8,0x85,0xff,0x0f,0x84,0xed,0,0,0};
 static const BYTE resolver[]={0x83,0xec,8,0x8b,1,0x25,0xff,0xff,0,0};
 static const BYTE exit_sig[]={0x8b,0x4c,0x24,0x54,0x64,0x89,0x0d,0,0,0,0,0x59,0x5f,0x5e,0x5d,0x5b,0x83,0xc4,0x4c,0xc3};
 BYTE patch[5];DWORD base=g_fov_base;
 if(g_wsg1_attempted||!base)return;g_wsg1_attempted=1;
 if(!guide72_signature(base+0x325765,caller,sizeof(caller))||
    !guide72_signature(base+0x31eb40,resolver,sizeof(resolver))||
    !guide72_signature(base+0x32594e,exit_sig,sizeof(exit_sig)))goto disabled;
 g_wsg1_resolver=base+0x31eb40;g_wsg1_abort=base+0x32594e;
 patch[0]=0xe8;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)wsg1_resolve_wrap-(base+0x325778);
 if(!guide72_patch(base+0x325773,patch,sizeof(patch)))goto disabled;
 g_wsg1_installed=1;
 m109_atomic_line("WSG1 installed: invalid weapon-slot request uses native handler exit");return;
 disabled:m109_atomic_line("WSG1 disabled: native signature/protection mismatch");
}
