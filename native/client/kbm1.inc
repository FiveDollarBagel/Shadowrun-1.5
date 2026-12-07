/* KBM1: HD58-based native ability/input discovery. DIAGNOSTIC ONLY.
 * Never synthesize input, invoke abilities, edit slots or replace the HUD.
 * The observers run on the native caller's thread. Only copies of selected
 * state enter the bounded queue; flushing never dereferences game objects.
 * Generated hook wrappers below preserve GPRs, flags, x87 and SSE state.
 */
#define KBM1_MAX 4096
typedef struct {
 DWORD event,tick,caller,human,identity,pawn,binding,view_mode,language_raw;
 DWORD category,selection,tech,magic,throwable,argument[4],slots[12];
 DWORD radial_open,repeat_bits,inhibit_bits,pawn984_bits,result;
} KBM1_EVENT;
static KBM1_EVENT g_kbm1_events[KBM1_MAX],g_kbm1_last_motion[2];
static volatile DWORD g_kbm1_lock;
static DWORD g_kbm1_base,g_kbm1_installed,g_kbm1_attempted,g_kbm1_count,g_kbm1_cursor;
static DWORD g_kbm1_flush_tick,g_kbm1_limit_logged,g_kbm1_motion_tick[2];
static DWORD g_kbm1_human,g_kbm1_identity;

__declspec(naked) static int CDECL kbm1_try_lock(void){__asm{
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [g_kbm1_lock],edx
 sete al
 movzx eax,al
 ret
}}
static DWORD kbm1_u32(DWORD a){return *(DWORD*)(ULONG_PTR)a;}
static DWORD kbm1_resolve(DWORD handle,DWORD bytes){
 DWORD entry,p;
 if(!handle||handle==0xffffffffUL)return 0;
 entry=g_kbm1_base+0xde8cf0UL+(handle&0xffffUL)*8;
 if(!guide72_range(entry,8,0)||kbm1_u32(entry+4)!=handle)return 0;
 p=kbm1_u32(entry);return guide72_range(p,bytes,0)?p:0;
}
static int kbm1_is_human(DWORD p){
 return guide72_range(p,0x694,0)&&kbm1_u32(p)==g_kbm1_base+0xb4b874UL;
}
static void kbm1_binding(KBM1_EVENT *e,DWORD binding){
 DWORD view,category,index,row,entries,count,item;
 if(!guide72_range(binding,0xd8,0)||kbm1_u32(binding)!=g_kbm1_base+0xb5ef8cUL)return;
 e->binding=binding;
 view=kbm1_u32(binding+0x18);
 if(guide72_range(view,0x464,0)){
  e->view_mode=*(BYTE*)(ULONG_PTR)(view+0x58);
  if(!e->human)e->human=kbm1_resolve(kbm1_u32(view+0x460),0x694);
 }
 e->category=category=kbm1_u32(binding+0xb0);
 e->selection=index=kbm1_u32(binding+0xb4);
 if(!*(BYTE*)(ULONG_PTR)(binding+0xc)||category>=3)return;
 row=g_kbm1_base+0xd062a0UL+category*0x30;
 if(!guide72_range(row,0x30,0))return;
 count=kbm1_u32(row+0x20);entries=kbm1_u32(row+0x24);
 if(count>32||index>=count)return;
 /* Check the entire array before adding the selection offset. */
 if(!guide72_range(entries,count*0x30,0))return;
 item=entries+index*0x30;
 e->tech=kbm1_u32(item+0x20);e->magic=kbm1_u32(item+0x24);e->throwable=kbm1_u32(item+0x28);
}
static int kbm1_player(KBM1_EVENT *e){
 DWORD i,view,p;
 if(!kbm1_is_human(e->human))return 0;
 e->identity=kbm1_u32(e->human+4);
 e->pawn=kbm1_resolve(kbm1_u32(e->human+0x11c),0xcd4);
 e->radial_open=*(BYTE*)(ULONG_PTR)(e->human+0x67c);
 e->repeat_bits=kbm1_u32(e->human+0x688);
 for(i=0;i<12;++i)e->slots[i]=kbm1_u32(e->human+0x338+i*4);
 if(e->pawn){e->inhibit_bits=kbm1_u32(e->pawn+0xcd0);e->pawn984_bits=kbm1_u32(e->pawn+0x984);}
 if(!e->binding){
  view=kbm1_resolve(kbm1_u32(e->human+0x690),0x84);
  if(view){p=kbm1_resolve(kbm1_u32(view+0x80),0xd8);if(p)kbm1_binding(e,p);}
 }
 return 1;
}
/* PUSHFD then PUSHAD gives EDI,ESI,EBP,oldESP,EBX,EDX,ECX,EAX,
 * EFLAGS,return-address,args... at saved[0..]. No guessed native calls. */
static void CDECL kbm1_observe(DWORD event,DWORD *saved){
 KBM1_EVENT e;DWORD i,now,receiver=saved[6],motion=event==2||event==3;
 if(!g_kbm1_installed||g_kbm1_count>=KBM1_MAX||!pGetTickCount)return;
 now=pGetTickCount();
 if(motion){
  i=event-2;
  if((event==2&&!saved[12])||(event==3&&saved[12]))return;
  if(now-g_kbm1_motion_tick[i]<150)return;
  if(!guide72_range(receiver,0xd8,0)||!*(BYTE*)(ULONG_PTR)(receiver+0xc))return;
 }
 if(!kbm1_try_lock())return;
 if(g_kbm1_count>=KBM1_MAX)goto done;
 mem_zero(&e,sizeof(e));e.event=event;e.tick=now;
 e.view_mode=e.language_raw=e.category=e.selection=e.tech=e.magic=e.throwable=e.result=0xffffffffUL;
 if(event<=8){
  e.caller=saved[9];
  for(i=0;i<(event==1||event==5?4:event==2||event==3||event==6?3:event==4||event==7?1:0);++i)
   e.argument[i]=saved[10+i];
 }
 if(event<=3){kbm1_binding(&e,receiver);}
 else if(event==4||event==5||event==8)e.human=receiver;
 else if(event==6||event==7){
  /* Reject stale/reused local objects and casts from bots/other pawns. */
  if(!kbm1_is_human(g_kbm1_human)||kbm1_u32(g_kbm1_human+4)!=g_kbm1_identity)goto done;
  e.human=g_kbm1_human;
  if(kbm1_resolve(kbm1_u32(e.human+0x11c),0xcd4)!=receiver)goto done;
 }else if(event==9||event==10){e.human=saved[1];e.result=saved[7]&255;}
 else goto done;
 if(!kbm1_player(&e))goto done;
 if(guide72_range(g_kbm1_base+0xe68cf8UL,1,0))e.language_raw=*(BYTE*)(ULONG_PTR)(g_kbm1_base+0xe68cf8UL);
 if(event<=4||event==8){g_kbm1_human=e.human;g_kbm1_identity=e.identity;}
 if(motion){
  KBM1_EVENT *last=&g_kbm1_last_motion[event-2];g_kbm1_motion_tick[event-2]=now;
  if(last->human==e.human&&last->identity==e.identity&&last->binding==e.binding&&
     last->category==e.category&&last->selection==e.selection&&last->view_mode==e.view_mode&&
     last->language_raw==e.language_raw&&last->tech==e.tech&&last->magic==e.magic&&last->throwable==e.throwable)goto done;
  *last=e;
 }
 /* A held radial trigger calls this path every frame; results (9/10)
  * record actual native attempts instead. Keep one request per 200ms. */
 if(event==8&&g_kbm1_count){
  KBM1_EVENT *last=&g_kbm1_events[g_kbm1_count-1];
  if(last->event==8&&last->human==e.human&&last->category==e.category&&last->selection==e.selection&&now-last->tick<200)goto done;
 }
 g_kbm1_events[g_kbm1_count++]=e;
 done:g_kbm1_lock=0;
}
static const char *kbm1_event_name(DWORD event){
 static const char *names[]={"INVALID","WHEEL_BUTTON","WHEEL_POINTER","WHEEL_ANALOG","WHEEL_EQUIP","SLOT_ASSIGN","MAGIC_CALL","THROW_CALL","RADIAL_REQUEST","MAGIC_RESULT","RADIAL_RESULT"};
 return event<=10?names[event]:names[0];
}
static void kbm1_flush(void){
 DWORD now,i,j,n=0,limit=0;KBM1_EVENT batch[4];char line[880],*p;
 if(!g_kbm1_installed||!pGetTickCount)return;
 now=pGetTickCount();if(now-g_kbm1_flush_tick<250)return;
 if(!kbm1_try_lock())return;
 g_kbm1_flush_tick=now;
 while(n<4&&g_kbm1_cursor<g_kbm1_count)batch[n++]=g_kbm1_events[g_kbm1_cursor++];
 if(g_kbm1_cursor==KBM1_MAX&&!g_kbm1_limit_logged){g_kbm1_limit_logged=1;limit=1;}
 g_kbm1_lock=0;
 /* Disk writes happen after releasing the queue lock and outside hooks. */
 for(i=0;i<n;++i){KBM1_EVENT *e=&batch[i];
  p=m109_cat(line,"KBM1 ");p=m109_cat(p,kbm1_event_name(e->event));p=fire1_num(p," ms=",e->tick);
  p=jump1_hexfield(p," caller=",e->caller?e->caller-g_kbm1_base:0);
  p=jump1_hexfield(p," human=",e->human);p=jump1_hexfield(p," handle=",e->identity);
  p=jump1_hexfield(p," pawn=",e->pawn);p=jump1_hexfield(p," binding=",e->binding);
  p=fire1_num(p," view58=",e->view_mode);p=fire1_num(p," language_raw=",e->language_raw);
  p=jump1_hexfield(p," category=",e->category);p=jump1_hexfield(p," selection=",e->selection);
  p=jump1_hexfield(p," tech=",e->tech);p=jump1_hexfield(p," magic=",e->magic);p=jump1_hexfield(p," throw=",e->throwable);
  p=m109_cat(p," args=");for(j=0;j<4;++j){if(j)p=m109_cat(p,",");p=m109_hex(p,e->argument[j]);}
  p=m109_cat(p," slots=");for(j=0;j<12;++j){if(j)p=m109_cat(p,j%4?",":"/");p=m109_hex(p,e->slots[j]);}
  p=fire1_num(p," wheel=",e->radial_open);p=jump1_hexfield(p," repeat_bits=",e->repeat_bits);
  p=jump1_hexfield(p," inhibit_bits=",e->inhibit_bits);p=jump1_hexfield(p," pawn984_bits=",e->pawn984_bits);
  p=jump1_hexfield(p," result=",e->result);*p=0;m109_atomic_line(line);
 }
 if(limit)m109_atomic_line("KBM1 CAPTURE_LIMIT 4096 events; observation stopped; restart for another capture");
}

/* Verified site signatures, transparent replay wrappers and installer follow. */

static DWORD g_kbm1_cont[10],g_kbm1_result_fail,g_kbm1_repeat_constant;
__declspec(naked) static void kbm1_button_wrap(void){__asm{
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
 call kbm1_observe
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 push esi
 mov esi,ecx
 cmp byte ptr [esi+0xc],0
 jmp dword ptr [g_kbm1_cont+0]
}}
__declspec(naked) static void kbm1_pointer_wrap(void){__asm{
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
 call kbm1_observe
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 sub esp,0xc
 push esi
 mov esi,ecx
 jmp dword ptr [g_kbm1_cont+4]
}}
__declspec(naked) static void kbm1_analog_wrap(void){__asm{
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
 call kbm1_observe
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 sub esp,0xc
 push esi
 mov esi,ecx
 jmp dword ptr [g_kbm1_cont+8]
}}
__declspec(naked) static void kbm1_equip_wrap(void){__asm{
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
 call kbm1_observe
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 sub esp,8
 push esi
 mov esi,ecx
 jmp dword ptr [g_kbm1_cont+12]
}}
__declspec(naked) static void kbm1_slot_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 5
 call kbm1_observe
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 mov eax,dword ptr [esp+0x10]
 mov edx,dword ptr [esp+0xc]
 jmp dword ptr [g_kbm1_cont+16]
}}
__declspec(naked) static void kbm1_magic_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 6
 call kbm1_observe
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 push esi
 mov esi,ecx
 movss xmm0,dword ptr [esi+0xcd0]
 jmp dword ptr [g_kbm1_cont+20]
}}
__declspec(naked) static void kbm1_throw_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 7
 call kbm1_observe
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 sub esp,8
 push esi
 mov esi,ecx
 jmp dword ptr [g_kbm1_cont+24]
}}
__declspec(naked) static void kbm1_radial_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 8
 call kbm1_observe
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 sub esp,0x14
 push ebx
 push esi
 mov esi,ecx
 jmp dword ptr [g_kbm1_cont+28]
}}
__declspec(naked) static void kbm1_magic_result_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 9
 call kbm1_observe
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 test al,al
 jz native_fail
 mov dword ptr [esi+0x68c],edi
 jmp dword ptr [g_kbm1_cont+32]
native_fail:
 jmp dword ptr [g_kbm1_result_fail]
}}
__declspec(naked) static void kbm1_radial_result_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 10
 call kbm1_observe
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 test al,al
 jz native_fail
 push eax
 mov eax,dword ptr [g_kbm1_repeat_constant]
 movss xmm0,dword ptr [eax]
 pop eax
 jmp dword ptr [g_kbm1_cont+36]
native_fail:
 jmp dword ptr [g_kbm1_result_fail]
}}

typedef struct {DWORD rva,n;BYTE bytes[12];void *wrapper;} KBM1_HOOK;
static const KBM1_HOOK kbm1_hooks[]={
 {0x50efd0,7,{0x56,0x8b,0xf1,0x80,0x7e,0x0c,0x00},kbm1_button_wrap},
 {0x50f240,6,{0x83,0xec,0x0c,0x56,0x8b,0xf1},kbm1_pointer_wrap},
 {0x50e2e0,6,{0x83,0xec,0x0c,0x56,0x8b,0xf1},kbm1_analog_wrap},
 {0x3c4fb0,6,{0x83,0xec,0x08,0x56,0x8b,0xf1},kbm1_equip_wrap},
 {0x37bf20,8,{0x8b,0x44,0x24,0x10,0x8b,0x54,0x24,0x0c},kbm1_slot_wrap},
 {0x3d8700,11,{0x56,0x8b,0xf1,0xf3,0x0f,0x10,0x86,0xd0,0x0c,0x00,0x00},kbm1_magic_wrap},
 {0x542bc0,6,{0x83,0xec,0x08,0x56,0x8b,0xf1},kbm1_throw_wrap},
 {0x3c4e70,7,{0x83,0xec,0x14,0x53,0x56,0x8b,0xf1},kbm1_radial_wrap},
 {0x3c4f72,10,{0x84,0xc0,0x74,0x29,0x89,0xbe,0x8c,0x06,0x00,0x00},kbm1_magic_result_wrap},
 {0x3c4f8b,12,{0x84,0xc0,0x74,0x10,0xf3,0x0f,0x10,0x05,0x50,0xba,0xf4,0x00},kbm1_radial_result_wrap},
};
static void kbm1_expected(DWORD i,BYTE *bytes){
 DWORD j;for(j=0;j<kbm1_hooks[i].n;++j)bytes[j]=kbm1_hooks[i].bytes[j];
 /* The sole displaced absolute operand follows the loaded image base. */
 if(i==9)*(DWORD*)(bytes+8)=g_kbm1_base+0xb4ba50UL;
}
static void kbm1_install(void){
 DWORD base=ct_title_base(),i,j,nt,done=0;BYTE bytes[12],patch[12];char line[160],*p;
 if(g_kbm1_attempted||!base)return;g_kbm1_attempted=1;
 if(!pVirtualProtect||!g_guide72_flush||!pGetTickCount){m109_atomic_line("KBM1 DISABLED required APIs unavailable");return;}
 if(!guide72_range(base,0x1000,0)||*(WORD*)(ULONG_PTR)base!=0x5a4d)goto wrong_image;
 nt=kbm1_u32(base+0x3c);if(nt>0xe00)goto wrong_image;nt+=base;
 if(kbm1_u32(nt)!=0x4550||*(WORD*)(ULONG_PTR)(nt+4)!=0x14c||
    kbm1_u32(nt+8)!=0x46a64663UL||*(WORD*)(ULONG_PTR)(nt+24)!=0x10b||
    kbm1_u32(nt+24+16)!=0x5896eaUL||kbm1_u32(nt+24+56)!=0x18b8000UL)goto wrong_image;
 g_kbm1_base=base;
 for(i=0;i<10;++i){
  kbm1_expected(i,bytes);
  if(!guide72_signature(base+kbm1_hooks[i].rva,bytes,kbm1_hooks[i].n)){
   p=m109_cat(line,"KBM1 SIGNATURE_MISMATCH rva=");p=m109_hex(p,kbm1_hooks[i].rva);*p=0;m109_atomic_line(line);return;
  }
  g_kbm1_cont[i]=base+kbm1_hooks[i].rva+kbm1_hooks[i].n;
 }
 g_kbm1_result_fail=base+0x3c4f9fUL;g_kbm1_repeat_constant=base+0xb4ba50UL;
 for(i=0;i<10;++i){
  for(j=0;j<12;++j)patch[j]=0x90;
  patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)kbm1_hooks[i].wrapper-(base+kbm1_hooks[i].rva+5);
  if(!guide72_patch(base+kbm1_hooks[i].rva,patch,kbm1_hooks[i].n))goto rollback;
  ++done;
 }
 g_kbm1_installed=1;
 m109_atomic_line("KBM1 INSTALLED HD58 diagnostic; native wheel/input observation; no new HUD or hotkeys; max=4096");return;
 rollback:
 while(done){--done;kbm1_expected(done,bytes);
  if(!guide72_patch(base+kbm1_hooks[done].rva,bytes,kbm1_hooks[done].n))
   m109_atomic_line("KBM1 ROLLBACK_WARNING transparent replay wrapper remains installed");
 }
 m109_atomic_line("KBM1 DISABLED hook installation failed; observation inactive");
 return;
 wrong_image:m109_atomic_line("KBM1 DISABLED unsupported executable metadata; no KBM1 patches installed");
}
