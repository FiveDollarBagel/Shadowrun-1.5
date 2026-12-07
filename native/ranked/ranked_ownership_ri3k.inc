/* Read-only native reservation identity + cached successful reply diagnostic.
 * Runtime ID wrappers hold their 64-bit identifier at +48h. These are native
 * join/reservation identifiers, not XNKEYs or Discord admission secrets.
 */
static void ri3l_observe(DWORD owner,DWORD message);
static DWORD g_ri3k_enabled,g_ri3k_cont,g_ri3k_logs,g_ri3k_snapshots,g_ri3k_attempted;
static DWORD ri3k_u32(DWORD p){return *(DWORD*)(ULONG_PTR)p;}
static int ri3k_readable(DWORD p,DWORD n){return p>=0x10000UL&&n&&p<=0xffffffffUL-n&&guide72_range(p,n,0);}
static char*ri3k_pair(char*q,const char*label,DWORD p){
 q=m109_cat(q,label);
 if(!ri3k_readable(p,8))return m109_cat(q,"unreadable");
 q=m109_hex(q,ri3k_u32(p+4));return m109_hex(q,ri3k_u32(p));
}
static void ri3k_line(char*line,char*q){
 *q=0;if(g_ri3k_logs>=1024)return;g_ri3k_logs++;m109_atomic_line(line);
}
static void CDECL ri3k_snapshot(const char*stage,DWORD owner,DWORD message,DWORD key){
 DWORD i,entry,remaining,state,holder,node,end,record,next,seen[32],j;char line[448],*q;
 if(!g_ri3k_enabled||!g_dedicated_advert_active||g_ri3k_snapshots>=64||g_ri3k_logs>=1024)return;
 if(!ri3k_readable(owner,0xe2c))return;
 g_ri3k_snapshots++;
 q=m109_cat(line,"RI3K SNAPSHOT stage=");q=m109_cat(q,stage);
 q=m109_cat(q," tick=");q=m109_hex(q,pGetTickCount?pGetTickCount():0);
 q=m109_cat(q," owner=");q=m109_hex(q,owner);
 if(key&&key<=0xffffffb0UL)q=ri3k_pair(q," reserve_id=",key+0x48);
 if(message&&message<=0xfffffdd0UL){
  q=ri3k_pair(q," source_id=",message+0xc0);
  q=ri3k_pair(q," connection_id=",message+0x110);
 }
 ri3k_line(line,q);
 for(i=0;i<16;i++){
  entry=owner+0x88+i*0x60;remaining=ri3k_u32(entry+4);
  if(!remaining)continue;
  q=m109_cat(line,"RI3K RESERVATION index=");q=m109_hex(q,i);
  q=m109_cat(q," initial=");q=m109_hex(q,ri3k_u32(entry));
  q=m109_cat(q," remaining=");q=m109_hex(q,remaining);
  q=ri3k_pair(q," reserve_id=",entry+0x50);
  q=ri3k_pair(q," native_time=",entry+0x58);ri3k_line(line,q);
 }
 holder=ri3k_u32(owner+0xe28);
 if(!ri3k_readable(holder,12))return;
 state=ri3k_u32(holder+8);if(!ri3k_readable(state,0x198))return;
 node=ri3k_u32(state+0x18c);end=state+0x194;
 /* Same bounded native peer-list layout used by 25A640/25A7C0. A peer
  * record is not by itself proof the player has completed joining. */
 for(i=0;node!=end&&i<32;i++){
  for(j=0;j<i;j++)if(seen[j]==node)return;
  seen[i]=node;if(!ri3k_readable(node,0xc0))return;
  record=ri3k_u32(node+0xb8);next=ri3k_u32(node+0xbc);
  if(!ri3k_readable(record,0x98))return;
  q=m109_cat(line,"RI3K PEER_RECORD index=");q=m109_hex(q,i);
  q=m109_cat(q," record=");q=m109_hex(q,record);
  q=ri3k_pair(q," connection_id=",record+0x90);ri3k_line(line,q);
  node=next;
 }
}
static void CDECL ri3k_cached(const DWORD*regs){
 DWORD message=regs[4];
 if(message>0xfffffdd0UL)return;
 ri3l_observe(regs[1],message);
 ri3k_snapshot("REPLY_REUSE",regs[1],message,message+0x1e0);
}
__declspec(naked) static void ri3k_wrap(void){__asm{
 pushfd
 pushad
 mov ebp,esp
 sub esp,220h
 and esp,0FFFFFFF0h
 fxsave [esp]
 sub esp,0Ch
 push ebp
 call ri3k_cached
 add esp,10h
 fxrstor [esp]
 mov esp,ebp
 popad
 popfd
 mov ecx,dword ptr [esp+18h]
 add ecx,98h
 jmp dword ptr [g_ri3k_cont]
}}
static int ri3k_signatures(DWORD b){
 static const BYTE site[]={0x8b,0x4c,0x24,0x18,0x81,0xc1,0x98,0,0,0,0x51};
 static const BYTE branch[]={0x84,0xc0,0x74,0x1b};
 return b&&dsr1_bytes(b+0x24aa9d,site,sizeof(site))&&dsr1_bytes(b+0x24aa99,branch,sizeof(branch));
}
static void ri3k_install(void){
 DWORD b;BYTE patch[10];
 if(g_ri3k_attempted||!g_dedicated_advert_active)return;g_ri3k_attempted=1;
 b=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");
 if(!pVirtualProtect||!g_guide72_flush||!ri3k_signatures(b)){
  m109_atomic_line("RI3K NOT_INSTALLED signature/API mismatch");return;
 }
 g_ri3k_cont=b+0x24aaa7;
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)ri3k_wrap-(b+0x24aaa2);
 for(DWORD i=5;i<10;i++)patch[i]=0x90;
 if(!guide72_patch(b+0x24aa9d,patch,10)){
  m109_atomic_line("RI3K NOT_INSTALLED protection failed");return;
 }
 g_ri3k_enabled=1;m109_atomic_line("RI3K INSTALLED reservation identity/reply reuse observer; no decisions changed");
}
