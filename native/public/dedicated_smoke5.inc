/* DSG5: dedicated-only gameplay fixes from accepted PF1 and MP1a client paths.
 * Keep server networking, A2d admission, DSG1-4 and native authority unchanged.
 * No client HUD/input modules are included. */
static DWORD g_dsg5_base;
typedef struct {DWORD rva,n;BYTE bytes[12];void *wrapper;} DSG5_HOOK;
static DWORD dsg5_u32(DWORD a){return *(DWORD*)(ULONG_PTR)a;}
static DWORD dsg5_resolve(DWORD handle,DWORD bytes){
 DWORD entry,p;
 if(!handle||handle==0xffffffffUL)return 0;
 entry=g_dsg5_base+0xde8cf0UL+(handle&0xffffUL)*8;
 if(!guide72_range(entry,8,0)||dsg5_u32(entry+4)!=handle)return 0;
 p=dsg5_u32(entry);return guide72_range(p,bytes,0)?p:0;
}
/* PF1: reset the native carryover bank after a confirmed protected world fall
 * has removed and unbound the pawn. No health/death/damage writes or synthetic
 * death callback. Exact player/pawn/world/thread identities, short lifetime,
 * authority guard and native-death cancellation keep this narrowly scoped. */
typedef struct {DWORD player,pid,pawn,bid,world,thread,tick,stage;} PF1_MARK;
static PF1_MARK g_pf1_marks[32];
static DWORD g_pf1_enabled,g_pf1_attempted,g_pf1_cont[4],g_pf1_seh[4];
static volatile DWORD g_pf1_lock;
__declspec(naked) static int CDECL pf1_lock(void){__asm{
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [g_pf1_lock],edx
 sete al
 movzx eax,al
 ret
}}
static int pf1_player(DWORD p){DWORD vt;
 if(!guide72_range(p,0x438,0))return 0;
 vt=dsg5_u32(p);
 return (vt==g_dsg5_base+0xb4a614||vt==g_dsg5_base+0xb4b874)&&
  dsg5_u32(vt+0x148)==g_dsg5_base+0x385710;
}
static void pf1_note(const char *kind,DWORD pid,DWORD bid,DWORD player){
 char line[400],*p;DWORD i;
 p=m109_cat(line,"PF1 ");p=m109_cat(p,kind);p=m109_cat(p," player=");p=m109_hex(p,pid);
 p=m109_cat(p," pawn=");p=m109_hex(p,bid);
 if(player){p=m109_cat(p," bank1=");for(i=0;i<4;++i){p=m109_hex(p,dsg5_u32(player+0x3b0+i*16));p=m109_cat(p,":");p=m109_hex(p,dsg5_u32(player+0x3b4+i*16));p=m109_cat(p," ");}}
 *p=0;m109_atomic_line(line);
}
static void CDECL pf1_observe(DWORD event,DWORD *saved){
 DWORD pawn,player,bid,pid,world,tid,now,i,index=32,free_index=32,caller=saved[9];PF1_MARK m;
 if(!g_pf1_enabled||!pGetTickCount||!pGetCurrentThreadId)return;
 world=dsg5_u32(g_dsg5_base+0xe79074);
 if(!guide72_range(world,0x10e,0)||!*(BYTE*)(ULONG_PTR)(world+0x10d))return;
 pawn=event==1?saved[10]:(event==4?saved[0]:saved[6]);
 if(!guide72_range(pawn,0xfa0,0))return;
 bid=dsg5_u32(pawn+4);if(dsg5_resolve(bid,0xfa0)!=pawn)return;
 player=event==4?saved[1]:dsg5_resolve(dsg5_u32(pawn+0xf90),0x438);
 if(!pf1_player(player))return;
 pid=dsg5_u32(player+4);if(dsg5_resolve(pid,0x438)!=player)return;
 if(event!=4&&dsg5_u32(player+0x11c)!=bid)return;
 tid=pGetCurrentThreadId();now=pGetTickCount();
 if(event==1&&caller!=g_dsg5_base+0x3a96c4)return; /* excludes landing damage */
 if(event==2&&(caller!=g_dsg5_base+0x431235||(dsg5_u32(pawn+0x28)&8)))return;
 if(!pf1_lock())return;
 for(i=0;i<32;++i){PF1_MARK *r=&g_pf1_marks[i];
  if(!r->stage||now-r->tick>5000){r->stage=0;if(free_index==32)free_index=i;continue;}
  if(r->player==player&&r->pid==pid&&r->pawn==pawn&&r->bid==bid&&r->world==world&&r->thread==tid)index=i;
 }
 if(event==1){
  if(index==32)index=free_index;
  if(index<32){PF1_MARK *r=&g_pf1_marks[index];
   r->player=player;r->pid=pid;r->pawn=pawn;r->bid=bid;r->world=world;r->thread=tid;r->tick=now;r->stage=1;
  }
  g_pf1_lock=0;if(index<32)pf1_note("WORLD_FALL",pid,bid,0);return;
 }
 if(index==32){g_pf1_lock=0;return;}
 if(event==3){g_pf1_marks[index].stage=0;g_pf1_lock=0;pf1_note("RETAIL_DEATH",pid,bid,0);return;} /* retail death handled it */
 if(event==2){g_pf1_marks[index].stage=2;g_pf1_lock=0;pf1_note("WORLD_REMOVE",pid,bid,0);return;}
 if(event!=4||g_pf1_marks[index].stage!=2||dsg5_u32(player+0x11c)!=0){g_pf1_lock=0;return;}
 m=g_pf1_marks[index];g_pf1_marks[index].stage=0;g_pf1_lock=0;
 /* The native unbind has cleared +11C. Save(false) now takes its native
  * no-pawn path, respecting its mode-specific dead-player gate before
  * clearing bank-1 equipment and supplying defaults.
  * Doing this AFTER unbind also prevents a last living-pawn save undoing it. */
 pf1_note("RESET_BEFORE",m.pid,m.bid,player);
 ((void (__thiscall *)(void*,DWORD))(ULONG_PTR)(g_dsg5_base+0x385710))((void*)(ULONG_PTR)player,0);
 pf1_note("RESET_AFTER",m.pid,m.bid,player);
}

__declspec(naked) static void pf1_fall_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 1
 call pf1_observe
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 push -1
 push dword ptr [g_pf1_seh+0]
 jmp dword ptr [g_pf1_cont+0]
}}

__declspec(naked) static void pf1_remove_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 2
 call pf1_observe
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 push -1
 push dword ptr [g_pf1_seh+4]
 jmp dword ptr [g_pf1_cont+4]
}}

__declspec(naked) static void pf1_death_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 3
 call pf1_observe
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 push -1
 push dword ptr [g_pf1_seh+8]
 jmp dword ptr [g_pf1_cont+8]
}}

__declspec(naked) static void pf1_unbind_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 4
 call pf1_observe
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 pop edi
 pop esi
 ret 4
}}

static const DSG5_HOOK pf1_hooks[]={
{0x3209b0,7,{0x6a,0xff,0x68,0xa6,0xeb,0xe4,0},pf1_fall_wrap},
{0x3bab40,7,{0x6a,0xff,0x68,0x99,0x76,0xe5,0},pf1_remove_wrap},
{0x3bacb0,7,{0x6a,0xff,0x68,0xd3,0x76,0xe5,0},pf1_death_wrap},
{0x37cb9c,5,{0x5f,0x5e,0xc2,0x04,0x00},pf1_unbind_wrap},
};
static void pf1_expected(DWORD i,BYTE *b){DWORD j;
 for(j=0;j<pf1_hooks[i].n;++j)b[j]=pf1_hooks[i].bytes[j];
 if(i<3)*(DWORD*)(b+3)=g_dsg5_base+(*(DWORD*)(b+3)-0x400000UL);
}
static void pf1_install(void){
 DWORD i,j,done=0,base=g_dsg5_base;BYTE expected[12],patch[12];
 static const BYTE save_sig[]={0x83,0xec,0x40,0x53,0x55,0x56};
 static const BYTE clear_sig[]={0xc6,0x84,0x1e,0xa4,0x03,0,0,7};
 static const BYTE unbind_sig[]={0xc7,0x81,0x1c,0x01,0,0,0,0,0,0};
 if(g_pf1_attempted||!base||!g_dedicated_advert_active)return;g_pf1_attempted=1;
 if(!pVirtualProtect||!g_guide72_flush||!pGetTickCount||!pGetCurrentThreadId)return;
 if(!guide72_signature(base+0x385710,save_sig,sizeof(save_sig))||
    !guide72_signature(base+0x3857bc,clear_sig,sizeof(clear_sig))||
    !guide72_signature(base+0x10edb4,unbind_sig,sizeof(unbind_sig)))goto disabled;
 for(i=0;i<4;++i){
  pf1_expected(i,expected);
  if(!guide72_signature(base+pf1_hooks[i].rva,expected,pf1_hooks[i].n))goto disabled;
  g_pf1_cont[i]=base+pf1_hooks[i].rva+pf1_hooks[i].n;
  if(i<3)g_pf1_seh[i]=*(DWORD*)(expected+3);
 }
 for(i=0;i<4;++i){
  for(j=0;j<12;++j)patch[j]=0x90;
  patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)pf1_hooks[i].wrapper-(base+pf1_hooks[i].rva+5);
  if(!guide72_patch(base+pf1_hooks[i].rva,patch,pf1_hooks[i].n))goto rollback;
  done++;
 }
 g_pf1_enabled=1;m109_atomic_line("DSG5 PF1 INSTALLED: protected world-fall carryover reset after native unbind; dedicated candidate");return;
 rollback:
 while(done){--done;pf1_expected(done,expected);if(!guide72_patch(base+pf1_hooks[done].rva,expected,pf1_hooks[done].n))m109_atomic_line("PF1 ROLLBACK_WARNING inactive replay wrapper remains");}
 disabled:m109_atomic_line("DSG5 PF1 DISABLED: unsupported signatures or install failure");
}

/* DSG5: port of accepted MP1a purchase guard. No packet formats, route decisions, server tick
 * rate, FPS limit, money, weapon creation or native inventory order changed.
 *
 * Crash 05BD4: 325DA0 overwrites the already resolved purchase slot with
 * pawn+835 (kInvalidWeapon=7). 325DB8 returns NULL for slots >=4, and
 * 325DBF dereferences it. Keep the original resolved slot when +835 is invalid.
 * Valid saved slots retain byte-for-byte retail behavior. Do not globally
 * change GUID lookup, skip exception handlers, or swallow access violations.
 */
static DWORD g_mp1_attempted,g_mp1_guard,g_mp1_cont;
/* MP1a: 03298 confirms the earlier resolved slot can itself be 7. The
 * native full-inventory selector falls back to active slots 834/833, both
 * of which can be invalid in smoke. At the COMMON purchase lookup, choose
 * primary slot 0 only for kInvalidWeapon (7). This is an explicit fallback
 * replacement policy: native drop and pickup messages still handle the item.
 * Do not globally alter slot selection or GUID lookup. */
static DWORD g_mp1a_cont;
static volatile DWORD g_mp1a_fallbacks;
__declspec(naked) static void mp1a_slot_wrap(void){__asm{
 pushfd
 cmp byte ptr [esp+0x18],7
 jne slot_ready
 mov byte ptr [esp+0x18],0
 lock inc dword ptr [g_mp1a_fallbacks]
 slot_ready:
 popfd
 mov ecx,dword ptr [esp+0x14]
 push ecx
 mov ecx,esi
 jmp dword ptr [g_mp1a_cont]
}}
static volatile DWORD g_mp1_prevented,g_mp1_last_slot,g_mp1_last_saved;
__declspec(naked) static void mp1_purchase_wrap(void){__asm{
 pushfd
 mov al,byte ptr [esi+0x835]
 cmp al,4
 jb valid_saved
 lock inc dword ptr [g_mp1_prevented]
 mov byte ptr [g_mp1_last_saved],al
 push eax
 mov eax,dword ptr [esp+0x1c]
 mov dword ptr [g_mp1_last_slot],eax
 pop eax
 jmp preserve_slot
 valid_saved:
 mov byte ptr [esp+0x18],al
 preserve_slot:
 popfd
 mov ecx,esi
 jmp dword ptr [g_mp1_cont]
}}
static void mp1_install(void){
 static const BYTE sig[]={0x8a,0x86,0x35,0x08,0,0,0x8b,0xce,0x88,0x44,0x24,0x14};
 static const BYTE next[]={0xe8,0x0f,0xcc,0x21,0,0x8b,0x4c,0x24,0x14,0x51,0x8b,0xce,0xe8,0xe3,0x92,0x21,0};
 BYTE patch[12],fallback[7];DWORD i,base=g_dsg5_base;
 if(g_mp1_attempted||!base||!g_dedicated_advert_active)return;g_mp1_attempted=1;
 if(!pVirtualProtect||!g_guide72_flush||!guide72_signature(base+0x325da0,sig,sizeof(sig))||
    !guide72_signature(base+0x325dac,next,sizeof(next)))goto disabled;
 for(i=0;i<12;i++)patch[i]=0x90;
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)mp1_purchase_wrap-(base+0x325da5);
 g_mp1_cont=base+0x325dac;
 for(i=0;i<7;i++)fallback[i]=0x90;
 fallback[0]=0xe9;*(DWORD*)(fallback+1)=(DWORD)(ULONG_PTR)mp1a_slot_wrap-(base+0x325db6);
 g_mp1a_cont=base+0x325db8;
 if(!guide72_patch(base+0x325da0,patch,12))goto disabled;
 if(!guide72_patch(base+0x325db1,fallback,7)){
  if(!guide72_patch(base+0x325da0,sig,sizeof(sig)))m109_atomic_line("MP1a ERROR: partial purchase patch; close the game");
  goto disabled;
 }
 g_mp1_guard=1;m109_atomic_line("DSG5 PURCHASE INSTALLED; invalid common slot uses primary slot 0; frame cap unchanged");return;
 disabled:m109_atomic_line("DSG5 PURCHASE DISABLED: signature/protection mismatch; do not run crash reproduction");
}

static DWORD g_dsg5_attempted,g_dsg5_reported_saved,g_dsg5_reported_common;
static void dsg5_install(void){
 if(g_dsg5_attempted||!g_dedicated_advert_active)return;
 g_dsg5_base=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");
 if(!g_dsg5_base)return;
 g_dsg5_attempted=1;
 pf1_install();mp1_install();
 m109_atomic_line(g_pf1_enabled&&g_mp1_guard?
 "DSG5 READY: protected-fall carryover and smoke purchase guards installed":
 "DSG5 INCOMPLETE: do not run smoke reproductions; inspect patch markers");
}
static void dsg5_flush(void){
 DWORD a=g_mp1_prevented,b=g_mp1a_fallbacks;char line[192],*p=line;
 if(!g_mp1_guard||(a==g_dsg5_reported_saved&&b==g_dsg5_reported_common))return;
 g_dsg5_reported_saved=a;g_dsg5_reported_common=b;
 p=m109_cat(p,"DSG5 PURCHASE saved_slot_preserved=");p=m109_hex(p,a);
 p=m109_cat(p," invalid_slot_fallback=");p=m109_hex(p,b);*p=0;m109_atomic_line(line);
}
