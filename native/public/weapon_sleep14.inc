/* WD14: guard final automatic sleep requests at AC514A/AC6D40 (scores),
 * AD242A (deactivator timers), ADA386 (threaded score result).
 * Explicit AC24AE and native queue implementations stay untouched.
 * The threaded queue acquires/releases its lock internally: skipping its
 * CALL does not leave its internal lock acquired. No body writes or wakes.
 * Immutable lease publication avoids dependence on the observer lock.
 */
typedef struct {
 DWORD epoch,serial,body,weapon,wid,world,physics,release,active;
 DWORD blocked[4];
} WD14_LEASE;
static volatile WD14_LEASE g_wd14_leases[16];
static DWORD g_wd14_enabled,g_wd14_attempted,g_wd14_queue,g_wd14_thread_queue;
static void wd14_bump(volatile DWORD *p){__asm{
 mov eax,p
 lock inc dword ptr [eax]
}}
/* Observer + native release locks held. Odd epoch means unpublished; locked
 * increments fence publication. Readers take bounded volatile snapshots.
 * Counters alone are mutable by readers; they are diagnostic, never policy. */
static void wd14_arm(DWORD index,const WD1_DROP *r){DWORD i,comp,body,manager,physics;volatile WD14_LEASE *l;
 if(index>=16)return;l=&g_wd14_leases[index];
 wd14_bump(&l->epoch);l->active=0;wd14_bump(&l->epoch);
 if(!g_wd14_enabled||r->stage!=3||r->authority!=1||r->slot>=2||!r->start_seen)return;
 comp=kbm1_resolve(kbm1_u32(r->weapon+0xa0),0x1c);if(!comp)return;
 body=kbm1_u32(comp+0x18);manager=kbm1_u32(g_kbm1_base+0xe790c4);
 if(!guide72_range(manager,0x158,0))return;physics=kbm1_u32(manager+0x154);
 if(!wd13_body(r->weapon,r->wid,body,r->world,physics))return;
 for(i=0;i<16;i++)if(i!=index&&g_wd14_leases[i].body==body){
  wd14_bump(&g_wd14_leases[i].epoch);g_wd14_leases[i].active=0;wd14_bump(&g_wd14_leases[i].epoch);
 }
 wd14_bump(&l->epoch);
 l->serial=r->serial;l->body=body;l->weapon=r->weapon;l->wid=r->wid;
 l->world=r->world;l->physics=physics;l->release=r->release;
 for(i=0;i<4;i++)l->blocked[i]=0;l->active=1;wd14_bump(&l->epoch);
}
static DWORD CDECL wd14_gate(DWORD site,DWORD physics,DWORD island){
 DWORD i,epoch,body,weapon,wid,world,release,now;volatile WD14_LEASE *l;
 if(!g_wd14_enabled||site>=4||!pGetTickCount||!physics||!island)return 0;
 if(!guide72_range(island,0x54,0)||kbm1_u32(island+0x18)!=physics)return 0;
 now=pGetTickCount();
 for(i=0;i<16;i++){
  l=&g_wd14_leases[i];epoch=l->epoch;if((epoch&1)||!l->active||l->physics!=physics)continue;
  body=l->body;weapon=l->weapon;wid=l->wid;world=l->world;release=l->release;
  if((DWORD)(now-release)>=3000||l->epoch!=epoch)continue;
  if(!wd13_body(weapon,wid,body,world,physics)||kbm1_u32(body+0x90)!=island)continue;
  if(l->epoch!=epoch||!l->active||kbm1_u32(body+0x90)!=island)continue;
  wd14_bump(&l->blocked[site]);return 1;
 }
 return 0;
}
/* Deferred logger, after WD13 throttle. Counts rejected automatic sleep
 * requests, not frames. A concurrent publication omits this log sample. */
static void wd14_log(DWORD index,DWORD serial,DWORD now){
 DWORD epoch,release,blocked[4],i;char line[256],*p;volatile WD14_LEASE *l;
 if(index>=16||!g_wd14_enabled)return;l=&g_wd14_leases[index];epoch=l->epoch;
 if((epoch&1)||l->serial!=serial)return;release=l->release;
 for(i=0;i<4;i++)blocked[i]=l->blocked[i];if(l->epoch!=epoch)return;
 p=m109_cat(line,"WD14 SLEEP");wd1_field(&p," id=",serial);wd1_field(&p," age_ms=",now-release);
 wd1_field(&p," score_a=",blocked[0]);wd1_field(&p," score_b=",blocked[1]);
 wd1_field(&p," timer=",blocked[2]);wd1_field(&p," threaded=",blocked[3]);
 *p=0;m109_atomic_line(line);
}

__declspec(naked) static void wd14_wrap0(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push dword ptr [ebx+44]
 push dword ptr [ebx+40]
 push 0
 call wd14_gate
 add esp,12
 test eax,eax
 jnz skip
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jmp dword ptr [g_wd14_queue]
 skip:
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 ret
}}

__declspec(naked) static void wd14_wrap1(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push dword ptr [ebx+44]
 push dword ptr [ebx+40]
 push 1
 call wd14_gate
 add esp,12
 test eax,eax
 jnz skip
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jmp dword ptr [g_wd14_queue]
 skip:
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 ret
}}

__declspec(naked) static void wd14_wrap2(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push dword ptr [ebx+44]
 push dword ptr [ebx+40]
 push 2
 call wd14_gate
 add esp,12
 test eax,eax
 jnz skip
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jmp dword ptr [g_wd14_queue]
 skip:
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 ret
}}

__declspec(naked) static void wd14_wrap3(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push dword ptr [ebx+44]
 push dword ptr [ebx+40]
 push 3
 call wd14_gate
 add esp,12
 test eax,eax
 jnz skip
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jmp dword ptr [g_wd14_thread_queue]
 skip:
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 ret
}}

static const KBM1_HOOK wd14_hooks[]={
 {0x6c514a,5,{0xe8,0xb1,0x88,0x00,0x00},wd14_wrap0},
 {0x6c6d40,5,{0xe8,0xbb,0x6c,0x00,0x00},wd14_wrap1},
 {0x6d242a,5,{0xe8,0xd1,0xb5,0xff,0xff},wd14_wrap2},
 {0x6da386,5,{0xe8,0xc5,0x36,0xff,0xff},wd14_wrap3}
};
static void wd14_install(void){DWORD i,done=0,base=g_kbm1_base;BYTE patch[5];
 static const BYTE queue[]={0x57,0x8b,0x7c,0x24,0x0c,0x80,0x67,0x28,0xf3};
 static const BYTE threaded[]={0x53,0x8b,0x5c,0x24,0x08,0x57,0x8b,0x7c,0x24,0x10,0x80,0x67,0x28,0xf3};
 static const BYTE tail[]={0x83,0xc4,0x08};
 if(g_wd14_attempted||!g_wd13_enabled||!base)return;g_wd14_attempted=1;
 if(!pVirtualProtect||!g_guide72_flush||!pGetTickCount)goto disabled;
 if(!guide72_signature(base+0x6cda00,queue,sizeof(queue))||
    !guide72_signature(base+0x6cda50,threaded,sizeof(threaded)))goto disabled;
 g_wd14_queue=base+0x6cda00;g_wd14_thread_queue=base+0x6cda50;
 for(i=0;i<4;i++)if(!guide72_signature(base+wd14_hooks[i].rva,wd14_hooks[i].bytes,5)||
  !guide72_signature(base+wd14_hooks[i].rva+5,tail,sizeof(tail)))goto disabled;
 for(i=0;i<4;i++){
  patch[0]=0xe8;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)wd14_hooks[i].wrapper-(base+wd14_hooks[i].rva+5);
  if(!guide72_patch(base+wd14_hooks[i].rva,patch,5))goto rollback;++done;
 }
 g_wd14_enabled=1;m109_atomic_line("WD14 SLEEP INSTALLED: four automatic sleep request paths; three-second unowned weapon lease; explicit deactivation unchanged");return;
 rollback:
 while(done){--done;if(!guide72_patch(base+wd14_hooks[done].rva,wd14_hooks[done].bytes,5))
  m109_atomic_line("WD14 SLEEP ROLLBACK_WARNING: inactive forwarding wrapper remains");}
 disabled:m109_atomic_line("WD14 SLEEP DISABLED: signature/install failure; WD13 settling retained");
}
