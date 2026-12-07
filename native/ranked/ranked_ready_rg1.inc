/* RG1: isolated two-account lobby HOLD and readiness observation.
 * Deliberately never permits a match start, including when both native bits
 * are set. Native readiness may be automatic; explicit consent is unproven.
 * Runs at the authoritative lobby tick under its existing network lock.
 * No player fields, stats, reservations, admission, or ready bits are written.
 */
static DWORD g_rg1_base,g_rg1_installed,g_rg1_attempted,g_rg1_logs;
static DWORD g_rg1_last_tick,g_rg1_last_mask=0xffffffffUL,g_rg1_ticks;
static void rg1_stop(void){
 typedef void(STDCALL*EXIT)(DWORD);HMODULE k=find_module("kernel32.dll");
 EXIT quit=k&&pGetProcAddress?(EXIT)pGetProcAddress(k,"ExitProcess"):0;
 m109_atomic_line("RG1 FATAL lobby hold unavailable; stopping temporary process");
 if(quit)quit(0xE601);__asm__ __volatile__("int $0x29"::"c"(7));
}
/* Bits 0/1 = assigned users present; bits 8/9 = native ready; bit 16 =
 * complete, structurally valid snapshot. Zero means invalid/unknown.
 */
static DWORD CDECL rg1_read(DWORD owner){
 DWORD s,node,end,n=0,j,k,user,slot,pnode,pend,pn,peer,matches,matched;
 DWORD users[16],peers[32],mask=0,idx;
 ULONGLONG uid;
 if(!g_rg1_base||!ri3k_readable(owner,0xe2c))return 0;
 s=ri3l_state(owner);if(!s)return 0;
 node=ri3k_u32(s+0x5c);end=s+0x68;
 while(node!=end){
  if(n==16||!ri3k_readable(node,0x5c))return 0;
  for(j=0;j<n;j++)if(users[j]==node)return 0;users[n++]=node;
  user=ri3k_u32(node+0x50);
  if(!ri3k_readable(user,0x190)||ri3k_u32(user)!=g_rg1_base+0xb3e2d8)return 0;
  uid=((ULONGLONG)ri3k_u32(user+0xa4)<<32)|ri3k_u32(user+0xa0);
  if(!ri3_allowed_uid(uid)||!ri3l_equal(node+0x48,(DWORD)uid,(DWORD)(uid>>32)))return 0;
  idx=(DWORD)uid-0x20000000UL;if(mask&(1UL<<idx))return 0;
  slot=ri3k_u32(user+0xec);if(slot>=32)return 0;
  pnode=ri3k_u32(s+0x18c);pend=s+0x194;pn=matches=matched=0;
  while(pnode!=pend){
   if(pn==32||!ri3k_readable(pnode,0xc0))return 0;
   for(k=0;k<pn;k++)if(peers[k]==pnode)return 0;peers[pn++]=pnode;
   peer=ri3k_u32(pnode+0xb8);
   if(!ri3k_readable(peer,0xb30)||ri3k_u32(peer)!=g_rg1_base+0xb3e5e0)return 0;
   if(ri3k_u32(peer+0xdc)==slot){matches++;matched=peer;}
   pnode=ri3k_u32(pnode+0xbc);
  }
  if(matches!=1)return 0;
  mask|=1UL<<idx;
  if(ri3k_u32(matched+0xb28)&1)mask|=1UL<<(idx+8);
  node=ri3k_u32(node+0x54);
 }
 if(n!=ri3k_u32(s+0xc8))return 0;
 return mask|0x10000UL;
}
static void CDECL rg1_tick(DWORD owner){
 typedef void(__attribute__((thiscall))*COUNTDOWN)(void*,int,float);
 DWORD mask,tick;char line[240],*q;
 if(!g_rg1_installed||!g_dedicated_advert_active||
    g_local_instance_tag<0x70000000UL||g_local_instance_tag>=0x80000000UL||
    owner!=g_rg1_base+0x153e520)rg1_stop();
 g_rg1_ticks++;
 /* Cancel through the game's replication function, not a raw structure write. */
 if(*(BYTE*)(ULONG_PTR)(owner+0xfc0))
  ((COUNTDOWN)(ULONG_PTR)(g_rg1_base+0x28b0a0))((void*)(ULONG_PTR)owner,0,0.0f);
 mask=rg1_read(owner);tick=pGetTickCount?pGetTickCount():0;
 if(g_rg1_logs>=512||(mask==g_rg1_last_mask&&tick-g_rg1_last_tick<5000))return;
 g_rg1_last_tick=tick;g_rg1_last_mask=mask;g_rg1_logs++;
 q=m109_cat(line,"RG1 HOLD tick=");q=m109_hex(q,tick);
 q=m109_cat(q," snapshot_valid=");q=m109_hex(q,(mask>>16)&1);
 q=m109_cat(q," present_mask=");q=m109_hex(q,mask&3);
 q=m109_cat(q," native_ready_mask=");q=m109_hex(q,(mask>>8)&3);
 q=m109_cat(q," explicit_ready_verified=0 start_allowed=0");*q=0;m109_atomic_line(line);
}
__declspec(naked) static void rg1_wrap(void){__asm{
 pushfd
 pushad
 mov ebp,esp
 sub esp,220h
 and esp,0FFFFFFF0h
 fxsave [esp]
 sub esp,0Ch
 push ecx
 call rg1_tick
 add esp,10h
 fxrstor [esp]
 mov esp,ebp
 /* Native predicate return AL=false. Preserve all other machine state. */
 mov dword ptr [esp+1Ch],0
 popad
 popfd
 ret
}}
static int rg1_signatures(DWORD b){
 static const BYTE tick[]={0xb9,0x20,0xe5,0x93,1,0xe8,0x86,0xd8,0xef,0xff,0x84,0xc0,0x0f,0x84,0xdd,0,0,0};
 static const BYTE edge[]={0x8b,0x13,0x8b,0x82,0xb4,0,0,0,0x68,0xa0,0x2c,0x94,1,0x8b,0xcb,0xff,0xd0};
 static const BYTE ready[]={0x8b,0x81,0x28,0xb,0,0,0x83,0xe0,1,0xc3};
 static const BYTE count[]={0xd9,0x44,0x24,8};
 /* Absolute operands below are separately checked to allow image relocation. */
 return b&&dsr1_bytes(b+0x388620,tick,1)&&ri3k_readable(b+0x388621,4)&&
  ri3k_u32(b+0x388621)==b+0x153e520&&dsr1_bytes(b+0x388625,tick+5,sizeof(tick)-5)&&
  dsr1_bytes(b+0x38885f,edge,9)&&ri3k_readable(b+0x388868,4)&&ri3k_u32(b+0x388868)==b+0x1542ca0&&
  dsr1_bytes(b+0x38886c,edge+13,4)&&dsr1_bytes(b+0x29e260,ready,sizeof(ready))&&
  dsr1_bytes(b+0x28b0a0,count,sizeof(count));
}
static void rg1_install(void){
 DWORD b;BYTE call[5],block[8];
 if(g_rg1_attempted)return;g_rg1_attempted=1;
 b=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");
 if(!pVirtualProtect||!g_guide72_flush||!rg1_signatures(b))rg1_stop();
 g_rg1_base=b;
 /* Block both native transition edges; don't alter shared loading predicates. */
 block[0]=0xe9;*(DWORD*)(block+1)=0xc;block[5]=block[6]=block[7]=0x90;
 call[0]=0xe8;*(DWORD*)(call+1)=(DWORD)(ULONG_PTR)rg1_wrap-(b+0x38862a);
 if(!guide72_patch(b+0x38885f,block,8)||!guide72_patch(b+0x388625,call,5))rg1_stop();
 g_rg1_installed=1;m109_atomic_line("RG1 INSTALLED hold-only private lobby; both start edges blocked; native ready is observation only");
}
