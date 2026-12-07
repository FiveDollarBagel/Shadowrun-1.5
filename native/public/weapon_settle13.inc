/* WD13: bounded grace for native motion inactivity scoring. No body writes.
 * Three verified retail integrator paths read low-byte inactivity counts at
 * motion+C/A, mask to 7 bits, max per body and min across the island.
 * Native callers AC512F / AC6D27 enqueue sleep only for a score above five.
 * A matching manual-drop lease supplies zero for three seconds, then leaves
 * the native reads untouched. Sleeping is island-wide: connected bodies can
 * also remain active during this short lease. No persistent flag to restore.
 */
typedef struct {
 DWORD serial,body,weapon,wid,world,physics,release,active,last_log;
 DWORD blocked[3];
} WD13_LEASE;
static WD13_LEASE g_wd13_leases[16];
static DWORD g_wd13_enabled,g_wd13_attempted,g_wd13_cont[3];
static void wd14_arm(DWORD,const WD1_DROP *);
static void wd14_log(DWORD,DWORD,DWORD);
static void wd14_install(void);
static int wd13_body(DWORD weapon,DWORD wid,DWORD body,DWORD world,DWORD physics){DWORD comp,manager;
 if(!weapon||!wid||!body||!world||!physics)return 0;
 if(kbm1_u32(g_kbm1_base+0xe79074)!=world||!guide72_range(world,0x10e,0)||
    *(BYTE*)(ULONG_PTR)(world+0x10d)!=1)return 0;
 if(kbm1_resolve(wid,0x450)!=weapon||kbm1_u32(weapon+4)!=wid||
    kbm1_u32(weapon+0x44c)||(kbm1_u32(weapon+0x28)&8))return 0;
 comp=kbm1_resolve(kbm1_u32(weapon+0xa0),0x1c);
 if(!comp||kbm1_u32(comp)!=g_kbm1_base+0xb309cc||kbm1_u32(comp+0x18)!=body)return 0;
 manager=kbm1_u32(g_kbm1_base+0xe790c4);
 if(!guide72_range(manager,0x158,0)||kbm1_u32(manager+0x154)!=physics)return 0;
 if(!guide72_range(body,0x1a0,0)||kbm1_u32(body+8)!=physics||
    kbm1_u32(body+0xa0)!=g_kbm1_base+0xbe8f8c||*(BYTE*)(ULONG_PTR)(body+0xa8)!=4)return 0;
 return 1;
}
/* Caller holds observer lock inside native release physics lock. */
static void wd13_arm(DWORD index,const WD1_DROP *r){DWORD comp,body,manager,physics,i;WD13_LEASE *l;
 wd14_arm(index,r);
 if(index>=16)return;l=&g_wd13_leases[index];mem_zero(l,sizeof(*l));
 if(!g_wd13_enabled||r->stage!=3||r->authority!=1||r->slot>=2||!r->start_seen)return;
 comp=kbm1_resolve(kbm1_u32(r->weapon+0xa0),0x1c);if(!comp)return;
 body=kbm1_u32(comp+0x18);manager=kbm1_u32(g_kbm1_base+0xe790c4);
 if(!guide72_range(manager,0x158,0))return;physics=kbm1_u32(manager+0x154);
 if(!wd13_body(r->weapon,r->wid,body,r->world,physics))return;
 for(i=0;i<16;i++)if(g_wd13_leases[i].body==body)g_wd13_leases[i].active=0;
 l->serial=r->serial;l->body=body;l->weapon=r->weapon;l->wid=r->wid;
 l->world=r->world;l->physics=physics;l->release=r->release;l->active=1;
}
/* Integrator thread: no native lock acquisition, allocations, physics calls
 * or file I/O. Nonblocking observer lock; contention retains native behavior.
 * All body/entity/world fields are revalidated before suppressing a score. */
static void CDECL wd13_gate(DWORD site,DWORD *saved){DWORD i,body,now;WD13_LEASE *l;
 if(!g_wd13_enabled||site>=3||!pGetTickCount||saved[1]<0xa0)return;
 body=saved[1]-0xa0;if(!wd1_lock())return;
 for(i=0;i<16;i++){
  l=&g_wd13_leases[i];if(!l->active||l->body!=body)continue;
  now=pGetTickCount();
  if((DWORD)(now-l->release)>=3000||!wd13_body(l->weapon,l->wid,body,l->world,l->physics)){
   l->active=0;continue;
  }
  saved[7]=0;saved[6]=0;++l->blocked[site];break;
 }
 g_wd1_lock=0;
}
/* Called only by deferred sampler, outside native physics lock. */
__declspec(noinline) static void wd13_log(DWORD index,DWORD serial,DWORD now,DWORD initial){
 WD13_LEASE l;char line[256],*p;DWORD age;
 if(index>=16||!g_wd13_enabled||!wd1_lock())return;
 if(g_wd13_leases[index].serial!=serial||(!initial&&(DWORD)(now-g_wd13_leases[index].last_log)<500)){
  g_wd1_lock=0;return;
 }
 g_wd13_leases[index].last_log=now;l=g_wd13_leases[index];g_wd1_lock=0;
 age=now-l.release;p=m109_cat(line,"WD13 SETTLE");
 wd1_field(&p," id=",serial);wd1_field(&p," age_ms=",age);
 wd1_field(&p," lease_live=",l.active&&age<3000);
 wd1_field(&p," path0=",l.blocked[0]);wd1_field(&p," path1=",l.blocked[1]);wd1_field(&p," path2=",l.blocked[2]);
 *p=0;m109_atomic_line(line);wd14_log(index,serial,now);
}

__declspec(naked) static void wd13_wrap0(void){__asm{
 movzx eax,byte ptr [esi+0x0c]
 movzx ecx,byte ptr [esi+0x0a]
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 0
 call wd13_gate
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jmp dword ptr [g_wd13_cont+0]
}}

__declspec(naked) static void wd13_wrap1(void){__asm{
 movzx eax,byte ptr [esi+0x0c]
 movzx ecx,byte ptr [esi+0x0a]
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
 call wd13_gate
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jmp dword ptr [g_wd13_cont+4]
}}

__declspec(naked) static void wd13_wrap2(void){__asm{
 movzx eax,byte ptr [esi+0x0c]
 movzx ecx,byte ptr [esi+0x0a]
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
 call wd13_gate
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jmp dword ptr [g_wd13_cont+8]
}}

static const KBM1_HOOK wd13_hooks[]={
 {0x6d773b,8,{0x0f,0xb6,0x46,0x0c,0x0f,0xb6,0x4e,0x0a},wd13_wrap0},
 {0x6d8e41,8,{0x0f,0xb6,0x46,0x0c,0x0f,0xb6,0x4e,0x0a},wd13_wrap1},
 {0x6d918e,8,{0x0f,0xb6,0x46,0x0c,0x0f,0xb6,0x4e,0x0a},wd13_wrap2}
};
static void wd13_install(void){DWORD i,j,done=0,base=g_kbm1_base;BYTE patch[8];
 if(g_wd13_attempted||!g_wd1_enabled||!base)return;g_wd13_attempted=1;
 if(!pVirtualProtect||!g_guide72_flush||!pGetTickCount)goto disabled;
 for(i=0;i<3;i++){
  /* Include the adjacent mask/comparison, not just the displaced loads. */
  static const BYTE tail[]={0x83,0xe0,0x7f,0x83,0xe1,0x7f,0x3b,0xc8};
  if(!guide72_signature(base+wd13_hooks[i].rva,wd13_hooks[i].bytes,8)||
     !guide72_signature(base+wd13_hooks[i].rva+8,tail,sizeof(tail)))goto disabled;
  g_wd13_cont[i]=base+wd13_hooks[i].rva+8;
 }
 for(i=0;i<3;i++){
  for(j=0;j<8;j++)patch[j]=0x90;
  patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)wd13_hooks[i].wrapper-(base+wd13_hooks[i].rva+5);
  if(!guide72_patch(base+wd13_hooks[i].rva,patch,8))goto rollback;
  ++done;
 }
 g_wd13_enabled=1;wd14_install();m109_atomic_line("WD13 SETTLE INSTALLED: three-second native sleep-score grace; recent unowned manual weapon drops only");return;
 rollback:
 while(done){--done;if(!guide72_patch(base+wd13_hooks[done].rva,wd13_hooks[done].bytes,8))
  m109_atomic_line("WD13 SETTLE ROLLBACK_WARNING: inactive replay wrapper remains");}
 disabled:m109_atomic_line("WD13 SETTLE DISABLED: unsupported signatures or install failure; WD12 release behavior retained");
}

#include "weapon_sleep14.inc"
