/* DSG2: prevent a cumulative acknowledgement from advancing beyond the
 * native send window. Retail loop at 270220 cannot advance once current
 * reaches end, so an impossible target otherwise spins forever.
 * No C calls, locks, I/O or floating-point work in this hook. */
static DWORD g_dsg2_installed,g_dsg2_attempted,g_dsg2_cont,g_dsg2_fail;
static volatile DWORD g_dsg2_drops,g_dsg2_last_slot,g_dsg2_last_current,g_dsg2_last_end,g_dsg2_last_target;
static DWORD g_dsg2_reported,g_dsg2_logs;
__declspec(naked) static void dsg2_guard(void){__asm{
 mov edx,dword ptr [esp+98h]
 pushfd
 push eax
 cmp dword ptr [g_dedicated_advert_active],0
 je original
 mov eax,dword ptr [esp+48h]
 sub eax,edx
 /* Retail target is zero-extended unsigned subtraction. Only intervene
  * if the native loop would run AND its target exceeds the send end. */
 cmp dword ptr [esi+614h],0
 jne original
 cmp dword ptr [esi+610h],eax
 jae original
 cmp dword ptr [esi+60Ch],0
 jne original
 cmp eax,dword ptr [esi+608h]
 jbe original
 mov dword ptr [g_dsg2_last_target],eax
 mov dword ptr [g_dsg2_last_slot],esi
 mov eax,dword ptr [esi+610h]
 mov dword ptr [g_dsg2_last_current],eax
 mov eax,dword ptr [esi+608h]
 mov dword ptr [g_dsg2_last_end],eax
 lock inc dword ptr [g_dsg2_drops]
 pop eax
 popfd
 jmp dword ptr [g_dsg2_fail]
original:
 pop eax
 popfd
 jmp dword ptr [g_dsg2_cont]
}}
static int dsg2_signatures(DWORD b){
 /* Generated from the supplied retail executable; relative code is ASLR-safe. */
 static const BYTE site[]={0x8b,0x94,0x24,0x98,0,0,0};
 static const BYTE target[]={0x8b,0x44,0x24,0x40,0x2b,0xc2,0x33,0xc9,0x89,0x86,0x38,0x17,0,0,0x89,0x8e,0x3c,0x17,0,0};
 static const BYTE loop[]={0x8b,0x86,0x14,0x06,0,0,0x3b,0x86,0x3c,0x17,0,0,0x8b,0x8e,0x10,0x06,0,0,0x77,0x35,0x72,0x08,0x3b,0x8e,0x38,0x17,0,0,0x73,0x2b};
 static const BYTE exit[]={0x8b,0x8c,0x24,0xb0,0,0,0,0x64,0x89,0x0d,0,0,0,0,0x59,0x5f,0x5e,0x5d,0x5b};
 static const BYTE advance[]={0x8b,0x41,0x0c,0x3b,0x41,0x04,0x77,0x30,0x72,0x07,0x8b,0x41,0x08,0x3b,0x01,0x73,0x27};
 return b&&dsr1_bytes(b+0x2701fe,site,sizeof(site))&&
  dsr1_bytes(b+0x270205,target,sizeof(target))&&dsr1_bytes(b+0x270220,loop,sizeof(loop))&&
  dsr1_bytes(b+0x2704ad,exit,sizeof(exit))&&dsr1_bytes(b+0x26b936,advance,sizeof(advance));
}
static void dsg2_install(void){
 DWORD b;BYTE patch[7];
 if(g_dsg2_attempted||!g_dedicated_advert_active)return;g_dsg2_attempted=1;
 b=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");
 if(!pVirtualProtect||!g_guide72_flush||!dsg2_signatures(b)){
  m109_atomic_line("DSG2 NOT_INSTALLED signature/API mismatch; DSG1 retained");return;
 }
 g_dsg2_cont=b+0x270205;g_dsg2_fail=b+0x2704ad;
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)dsg2_guard-(b+0x270203);patch[5]=patch[6]=0x90;
 if(!guide72_patch(b+0x2701fe,patch,7)){
  m109_atomic_line("DSG2 NOT_INSTALLED protection failed; DSG1 retained");return;
 }
 g_dsg2_installed=1;m109_atomic_line("DSG2 installed: dedicated acknowledgement target bounded by native send window");
}
static void dsg2_flush(void){
 DWORD n=g_dsg2_drops;char line[256],*p=line;
 if(!g_dsg2_installed||n==g_dsg2_reported||g_dsg2_logs>=128)return;
 g_dsg2_reported=n;g_dsg2_logs++;
 p=m109_cat(p,"DSG2 ACK_RANGE_REJECT count=");p=m109_hex(p,n);
 p=m109_cat(p," slot=");p=m109_hex(p,g_dsg2_last_slot);
 p=m109_cat(p," current=");p=m109_hex(p,g_dsg2_last_current);
 p=m109_cat(p," end=");p=m109_hex(p,g_dsg2_last_end);
 p=m109_cat(p," target=");p=m109_hex(p,g_dsg2_last_target);
 *p=0;m109_atomic_line(line);
}
