/* DSG1: reject a missing native message decoder on dedicated servers.
 * Hook AFTER the registry lookup, BEFORE logging or decoder dereferences.
 * Return through the existing failed-decode stream cleanup. Valid decoders
 * replay the overwritten instruction exactly. No routes/native slots edited.
 */
static DWORD g_dsg1_installed,g_dsg1_attempted,g_dsg1_cont,g_dsg1_fail,g_dsg1_logger;
static volatile DWORD g_dsg1_drops,g_dsg1_last_type,g_dsg1_last_queue;
static DWORD g_dsg1_reported,g_dsg1_logs;
__declspec(naked) static void dsg1_guard(void){__asm{
 pushfd
 test eax,eax
 jnz original
 cmp dword ptr [g_dedicated_advert_active],0
 je original
 push eax
 mov eax,dword ptr [esp+28h]
 mov dword ptr [g_dsg1_last_type],eax
 mov dword ptr [g_dsg1_last_queue],esi
 lock inc dword ptr [g_dsg1_drops]
 pop eax
 popfd
 mov dword ptr [esp+1Ch],0
 jmp dword ptr [g_dsg1_fail]
original:
 popfd
 push eax
 mov eax,dword ptr [g_dsg1_logger]
 mov edi,dword ptr [eax]
 pop eax
 jmp dword ptr [g_dsg1_cont]
}}
static int dsg1_signatures(DWORD b){
 static const BYTE lookup[]={0x8b,0x54,0x24,0x20,0x52,0xe8,0x02,0x69,0xff,0xff,0x8b,0xc8,0xe8,0xab,0x6b,0xff,0xff};
 static const BYTE after[]={0x85,0xff,0x8b,0xd8,0x89,0x5c,0x24,0x1c};
 static const BYTE cleanup[]={0x8d,0x4c,0x24,0x24,0xe8,0xdb,0xbf,0xfe,0xff,0xe9,0x90,0,0,0};
 static const BYTE finish[]={0x8d,0x4c,0x24,0x24,0xc7,0x44,0x24,0x64,0xff,0xff,0xff,0xff,0xe8,0xf5,0xcc,0xfe,0xff,0x8b,0x44,0x24,0x1c};
 BYTE site[6]={0x8b,0x3d,0,0,0,0};*(DWORD*)(site+2)=b+0x13b7b40;
 return b&&dsr1_bytes(b+0x270fe4,lookup,sizeof(lookup))&&
  dsr1_bytes(b+0x270ff5,site,sizeof(site))&&dsr1_bytes(b+0x270ffb,after,sizeof(after))&&
  dsr1_bytes(b+0x2711dc,cleanup,sizeof(cleanup))&&dsr1_bytes(b+0x27127a,finish,sizeof(finish));
}
static void dsg1_install(void){
 DWORD b;BYTE patch[6];
 if(g_dsg1_attempted||!g_dedicated_advert_active)return;g_dsg1_attempted=1;
 b=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");
 if(!pVirtualProtect||!g_guide72_flush||!dsg1_signatures(b)){
  m109_atomic_line("DSG1 NOT_INSTALLED signature/API mismatch; DSR3 retained");return;
 }
 g_dsg1_cont=b+0x270ffb;g_dsg1_fail=b+0x2711dc;g_dsg1_logger=b+0x13b7b40;
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)dsg1_guard-(b+0x270ffa);patch[5]=0x90;
 if(!guide72_patch(b+0x270ff5,patch,6)){
  m109_atomic_line("DSG1 NOT_INSTALLED protection failed; DSR3 retained");return;
 }
 g_dsg1_installed=1;m109_atomic_line("DSG1 installed: dedicated missing message decoder uses native failure cleanup");
}
static void dsg1_flush(void){
 DWORD n=g_dsg1_drops;char line[192],*p=line;
 if(!g_dsg1_installed||n==g_dsg1_reported||g_dsg1_logs>=128)return;
 g_dsg1_reported=n;g_dsg1_logs++;
 p=m109_cat(p,"DSG1 UNKNOWN_DECODER drops=");p=m109_hex(p,n);
 p=m109_cat(p," last_type=");p=m109_hex(p,g_dsg1_last_type);
 p=m109_cat(p," last_queue=");p=m109_hex(p,g_dsg1_last_queue);
 *p=0;m109_atomic_line(line);
}
