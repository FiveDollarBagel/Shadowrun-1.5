/* RG4: normalize the native create-user event before authorization/replication;
 * reject later team requests that disagree with the immutable assignment.
 * No game-user fields or Ready flags are written. Original authorization runs
 * after normalization, including native ownership/duplicate/name checks.
 * Scoped to this assigned dedicated instance, never client or casual hosting.
 */
static DWORD g_rg4_base,g_rg4_installed,g_rg4_attempted,g_rg4_cont,g_rg4_seh,g_rg4_logs;
static DWORD g_rg4_assigned,g_rg4_blocked;
static void rg4_log(DWORD op,ULONGLONG uid,DWORD requested,DWORD assigned,DWORD blocked){
 char line[320],*q;
 if(g_rg4_logs>=512)return;g_rg4_logs++;
 q=m109_cat(line,"RG4 TEAM tick=");q=m109_hex(q,pGetTickCount?pGetTickCount():0);
 q=m109_cat(q," op=");q=m109_hex(q,op);
 q=m109_cat(q," uid=");q=m109_hex(q,(DWORD)(uid>>32));q=m109_hex(q,(DWORD)uid);
 q=m109_cat(q," requested=");q=m109_hex(q,requested);
 q=m109_cat(q," assigned=");q=m109_hex(q,assigned);
 q=m109_cat(q," blocked=");q=m109_hex(q,blocked);*q=0;m109_atomic_line(line);
}
/* Returns 1 to continue ORIGINAL authorization, never "already authorized".
 * Returns 0 to reject through its normal boolean result/ret4 contract. */
static DWORD CDECL rg4_filter(DWORD owner,DWORD message){
 DWORD op,index,requested,assigned;ULONGLONG uid;
 if(!g_rg4_installed||!g_dedicated_advert_active||!g_rg3_count||
    g_local_instance_tag<0x70000000UL||g_local_instance_tag>=0x80000000UL||
    owner!=g_rg4_base+0x153e520)return 1;
 if(!ri3k_readable(message,0x2f0)||ri3k_u32(message)!=g_rg4_base+0xb3a820)return 0;
 op=ri3k_u32(message+0xd0);
 if(op!=0&&op!=2&&op!=10)return 1;
 uid=((ULONGLONG)ri3k_u32(message+0x124)<<32)|ri3k_u32(message+0x120);
 index=rg3_uid_index(uid);requested=ri3k_u32(message+0x250);
 if(index>=g_rg3_count){g_rg4_blocked++;rg4_log(op,uid,requested,0xffffffffUL,1);return 0;}
 assigned=g_rg3_team[index];
 if(op){
  if(requested!=assigned){g_rg4_blocked++;rg4_log(op,uid,requested,assigned,1);return 0;}
  return 1;
 }
 if(requested!=assigned){
  if(!guide72_range(message+0x250,4,1)||!guide72_range(message+0x210,1,1))return 0;
  *(DWORD*)(ULONG_PTR)(message+0x250)=assigned;
  /* Native property copy (2821f0) invalidates its cached display string. */
  *(BYTE*)(ULONG_PTR)(message+0x210)=0;
 }
 g_rg4_assigned++;rg4_log(op,uid,requested,assigned,0);return 1;
}
__declspec(naked) static void rg4_wrap(void){__asm{
 pushfd
 pushad
 mov ebp,esp
 sub esp,220h
 and esp,0FFFFFFF0h
 fxsave [esp]
 sub esp,8
 push dword ptr [ebp+28h]
 push ecx
 call rg4_filter
 add esp,10h
 test eax,eax
 jz denied
 fxrstor [esp]
 mov esp,ebp
 popad
 popfd
 push 0FFFFFFFFh
 push dword ptr [g_rg4_seh]
 jmp dword ptr [g_rg4_cont]
denied:
 mov dword ptr [ebp+1Ch],0
 fxrstor [esp]
 mov esp,ebp
 popad
 popfd
 ret 4
}}
static int rg4_signatures(DWORD b){
 static const BYTE prolog[]={0x6a,0xff,0x68};
 static const BYTE after[]={0x64,0xa1,0,0,0,0,0x50,0x83,0xec,0x14,0x53,0x55,0x56,0x57};
 /* Original serializer routes exactly create(0), team(2), auto-team(10)
  * through the team property at message+20c, whose value is at +44. */
 static const BYTE team_wire[]={0x8b,0x45,0,0x85,0xc0,0x74,9,0x3b,0xc3,0x74,5,0x83,0xf8,10,0x75,0x0e,
  0x8d,0x8f,0x0c,2,0,0,0x51,0x8b,0xce,0xe8,0x5d,0xfd,0xff,0xff};
 static const BYTE team_apply[]={0x8d,0xae,0x48,1,0,0,0x81,0xc3,0x0c,2,0,0,0x53,0x8b,0xcd,0xe8,0x7d,0x55,0xfe,0xff,
  0x56,0xe8,0xd7,0x6d,0x0e,0};
 static const BYTE copy[]={0x8b,0xc1,0x8b,0x4c,0x24,4,0x85,0xc9,0x74,0x0f,0x83,0xc1,0x44,0x8b,9,0x89,0x48,0x44,0xc6,0x40,4,0,0xc2,4,0};
 return b&&dsr1_bytes(b+0x2851c0,prolog,sizeof(prolog))&&
  ri3k_readable(b+0x2851c3,4)&&ri3k_u32(b+0x2851c3)==b+0xa47972&&
  dsr1_bytes(b+0x2851c7,after,sizeof(after))&&
  dsr1_bytes(b+0x29c1d5,team_wire,sizeof(team_wire))&&
  dsr1_bytes(b+0x29cc5f,team_apply,sizeof(team_apply))&&
  dsr1_bytes(b+0x2821f0,copy,sizeof(copy))&&
  ri3k_readable(b+0xb3a830,4)&&ri3k_u32(b+0xb3a830)==b+0x29bae0;
}
static void rg4_install(void){
 DWORD b;BYTE patch[7];
 if(g_rg4_attempted)return;g_rg4_attempted=1;
 b=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");
 if(!g_rg3_count||!pVirtualProtect||!g_guide72_flush||!rg4_signatures(b))rg2_stop();
 g_rg4_base=b;g_rg4_cont=b+0x2851c7;g_rg4_seh=b+0xa47972;
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)rg4_wrap-(b+0x2851c5);patch[5]=patch[6]=0x90;
 g_rg4_installed=1;
 if(!guide72_patch(b+0x2851c0,patch,7))rg2_stop();
 m109_atomic_line("RG4 TEAMS INSTALLED native join assignment and server team lock; original authorization retained");
}
