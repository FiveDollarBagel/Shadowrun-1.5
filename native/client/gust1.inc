/* GUST1 /199.24.1: passive native Gust/projectile diagnostic.
 * No writes to native actors, velocities, frame caps or simulation clocks.
 * Record a bounded 3-second window in RAM; flush AFTER the window from render.
 * Kind 0 = Gust activation entry; this does not prove the cast succeeded.
 * Kinds 4..6 are physical-interface slots; their semantics remain unconfirmed.
 */
#define GUST1_CAPACITY 16384
#define GUST1_WINDOWS 8
static DWORD g_gust1_base,g_gust1_installed,g_gust1_failed;
static volatile DWORD g_gust1_lock;
static DWORD g_gust1_state,g_gust1_begin,g_gust1_window,g_gust1_count;
static DWORD g_gust1_cursor,g_gust1_dropped,g_gust1_skipped;
static DWORD g_gust1_cast_cont,g_gust1_tick_cont,g_gust1_local_cont,g_gust1_world_cont;
static DWORD g_gust1_body144_cont,g_gust1_body148_cont,g_gust1_body14c_cont;
typedef struct {DWORD kind,ms,owner,identity,vtable,caller,dt_lo,dt_hi,time_lo,time_hi;
 DWORD body,flags,local[3],world[3],arg[3],scalar;} GUST1_EVENT;
static GUST1_EVENT g_gust1_events[GUST1_CAPACITY];
__declspec(naked) static int CDECL gust1_try_lock(void){__asm{
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [g_gust1_lock],edx
 sete al
 movzx eax,al
 ret
}}
static void CDECL gust1_record(DWORD owner,DWORD kind,DWORD caller,DWORD vector,DWORD scalar){
 DWORD now,clock,i;GUST1_EVENT *e;BYTE *o=(BYTE*)(ULONG_PTR)owner;
 if(!g_gust1_installed||!owner||!pGetTickCount||kind>6)return;
 /* Avoid locking/reading native fields outside capture. */
 if(kind&&g_gust1_state!=1)return;
 if(!gust1_try_lock())return;
 now=pGetTickCount();
 if(g_gust1_state==1&&now-g_gust1_begin>=3000)g_gust1_state=2;
 if(kind==0){
  if(g_gust1_state==2){++g_gust1_skipped;goto done;}
  if(!g_gust1_state){
   if(g_gust1_window>=GUST1_WINDOWS)goto done;
   ++g_gust1_window;g_gust1_begin=now;g_gust1_count=0;
   g_gust1_cursor=0;g_gust1_dropped=0;g_gust1_skipped=0;g_gust1_state=1;
  }
 }
 if(g_gust1_state!=1)goto done;
 if(g_gust1_count>=GUST1_CAPACITY){++g_gust1_dropped;goto done;}
 e=&g_gust1_events[g_gust1_count++];mem_zero(e,sizeof(*e));
 e->kind=kind;e->ms=now-g_gust1_begin;e->owner=owner;
 e->identity=*(DWORD*)(o+4);e->vtable=*(DWORD*)o-g_gust1_base;
 e->caller=caller?caller-g_gust1_base:0;
 clock=*(DWORD*)(ULONG_PTR)(g_gust1_base+0xe6deec);
 if(clock){e->dt_lo=*(DWORD*)(ULONG_PTR)(clock+0x40);e->dt_hi=*(DWORD*)(ULONG_PTR)(clock+0x44);
  e->time_lo=*(DWORD*)(ULONG_PTR)(clock+0x30);e->time_hi=*(DWORD*)(ULONG_PTR)(clock+0x34);}
 /* Only the verified Projectile vtable permits the extended projectile reads. */
 if(e->vtable==0xb5d104){
  e->body=*(DWORD*)(o+0xa0);
  e->flags=o[0x3cf]|((DWORD)o[0x3ea]<<8)|((DWORD)o[0x3ec]<<16);
  for(i=0;i<3;++i){e->local[i]=*(DWORD*)(o+0x354+i*4);e->world[i]=*(DWORD*)(o+0x36c+i*4);}
 }else if(kind>=4)e->body=*(DWORD*)(o+0xa0);
 if(kind>=4&&vector&&mh24_safe(vector,12))
  for(i=0;i<3;++i)e->arg[i]=((DWORD*)(ULONG_PTR)vector)[i];
 e->scalar=scalar;
 done:g_gust1_lock=0;
}
__declspec(noinline) static void CDECL gust1_flush(void){
 DWORD now,n,i;char line[1024],*p;GUST1_EVENT *e;
 if(!g_gust1_installed||!g_gust1_state||!pGetTickCount||!gust1_try_lock())return;
 now=pGetTickCount();
 if(g_gust1_state==1){if(now-g_gust1_begin<3000)goto done;g_gust1_state=2;}
 if(!g_gust1_cursor){p=m109_cat(line,"GUST1 BEGIN");p=fire1_num(p," window=",g_gust1_window);
  p=fire1_num(p," start_ms=",g_gust1_begin);p=fire1_num(p," rows=",g_gust1_count);
  p=fire1_num(p," overflow=",g_gust1_dropped);*p=0;m109_atomic_line(line);}
 for(n=0;n<64&&g_gust1_cursor<g_gust1_count;++n){
  e=&g_gust1_events[g_gust1_cursor];p=m109_cat(line,"GUST1 EVENT");
  p=fire1_num(p," window=",g_gust1_window);p=fire1_num(p," seq=",g_gust1_cursor++);
  p=fire1_num(p," kind=",e->kind);p=fire1_num(p," ms=",e->ms);
  p=jump1_hexfield(p," owner=",e->owner);p=jump1_hexfield(p," identity=",e->identity);
  p=jump1_hexfield(p," vtable_rva=",e->vtable);p=jump1_hexfield(p," caller_rva=",e->caller);
  p=jump1_hexfield(p," dt_lo=",e->dt_lo);p=jump1_hexfield(p," dt_hi=",e->dt_hi);
  p=jump1_hexfield(p," time_lo=",e->time_lo);p=jump1_hexfield(p," time_hi=",e->time_hi);
  p=jump1_hexfield(p," body=",e->body);p=jump1_hexfield(p," flags=",e->flags);
  for(i=0;i<3;++i)p=jump1_hexfield(p,i==0?" local_x=":i==1?" local_y=":" local_z=",e->local[i]);
  for(i=0;i<3;++i)p=jump1_hexfield(p,i==0?" world_x=":i==1?" world_y=":" world_z=",e->world[i]);
  for(i=0;i<3;++i)p=jump1_hexfield(p,i==0?" arg_x=":i==1?" arg_y=":" arg_z=",e->arg[i]);
  p=jump1_hexfield(p," scalar=",e->scalar);*p=0;m109_atomic_line(line);
 }
 if(g_gust1_cursor==g_gust1_count){p=m109_cat(line,"GUST1 END");
  p=fire1_num(p," window=",g_gust1_window);p=fire1_num(p," casts_skipped_while_flushing=",g_gust1_skipped);
  p=fire1_num(p," remaining_windows=",GUST1_WINDOWS-g_gust1_window);*p=0;m109_atomic_line(line);g_gust1_state=0;}
 done:g_gust1_lock=0;
}

__declspec(naked) static void gust1_cast_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push 0
 push 0
 push dword ptr [ebx+36]
 push 0
 push dword ptr [ebx+24]
 call gust1_record
 add esp,20
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 sub esp,0x20
 mov eax,dword ptr [esp+0x24]
 jmp dword ptr [g_gust1_cast_cont]
}}

__declspec(naked) static void gust1_tick_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push 0
 push 0
 push 0
 push 1
 push dword ptr [ebx+4]
 call gust1_record
 add esp,20
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 movss dword ptr [esp+0x40],xmm0
 jmp dword ptr [g_gust1_tick_cont]
}}

__declspec(naked) static void gust1_local_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push 0
 push 0
 push dword ptr [ebx+36]
 push 2
 push dword ptr [ebx+24]
 call gust1_record
 add esp,20
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 lea eax,[ecx+0x354]
 jmp dword ptr [g_gust1_local_cont]
}}

__declspec(naked) static void gust1_world_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push 0
 push 0
 push dword ptr [ebx+36]
 push 3
 push dword ptr [ebx+24]
 call gust1_record
 add esp,20
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 lea eax,[ecx+0x36c]
 jmp dword ptr [g_gust1_world_cont]
}}

__declspec(naked) static void gust1_body144_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push 0
 push dword ptr [ebx+40]
 push dword ptr [ebx+36]
 push 4
 push dword ptr [ebx+24]
 call gust1_record
 add esp,20
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 sub esp,8
 mov eax,dword ptr [ecx+0xa0]
 jmp dword ptr [g_gust1_body144_cont]
}}

__declspec(naked) static void gust1_body148_wrap(void){__asm{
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
 push dword ptr [ebx+36]
 push 5
 push dword ptr [ebx+24]
 call gust1_record
 add esp,20
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 sub esp,8
 mov eax,dword ptr [ecx+0xa0]
 jmp dword ptr [g_gust1_body148_cont]
}}

__declspec(naked) static void gust1_body14c_wrap(void){__asm{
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
 push dword ptr [ebx+36]
 push 6
 push dword ptr [ebx+24]
 call gust1_record
 add esp,20
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 sub esp,8
 mov eax,dword ptr [ecx+0xa0]
 jmp dword ptr [g_gust1_body14c_cont]
}}

static struct {DWORD rva,n;void *target;BYTE original[12];} gust1_patches[]={
 {0x468ac0,7,(void*)gust1_cast_wrap,{0x83,0xec,0x20,0x8b,0x44,0x24,0x24}},
 {0x4d45e4,6,(void*)gust1_tick_wrap,{0xf3,0x0f,0x11,0x44,0x24,0x40}},
 {0x4d17e0,6,(void*)gust1_local_wrap,{0x8d,0x81,0x54,0x03,0x00,0x00}},
 {0x4d1800,6,(void*)gust1_world_wrap,{0x8d,0x81,0x6c,0x03,0x00,0x00}},
 {0x211420,9,(void*)gust1_body144_wrap,{0x83,0xec,0x08,0x8b,0x81,0xa0,0x00,0x00,0x00}},
 {0x211480,9,(void*)gust1_body148_wrap,{0x83,0xec,0x08,0x8b,0x81,0xa0,0x00,0x00,0x00}},
 {0x2114e0,9,(void*)gust1_body14c_wrap,{0x83,0xec,0x08,0x8b,0x81,0xa0,0x00,0x00,0x00}},
};
__declspec(noinline) static void gust1_install(void){DWORD base=ct_title_base(),i,j;BYTE patch[12];
 if(g_gust1_installed||g_gust1_failed||!base||!g_guide72_flush)return;
 for(i=0;i<7;++i)if(!guide72_signature(base+gust1_patches[i].rva,gust1_patches[i].original,gust1_patches[i].n)){
  g_gust1_failed=1;m109_atomic_line("GUST1 INSTALL_FAILED signature mismatch; no Gust hooks installed");return;
 }
 g_gust1_base=base;
 g_gust1_cast_cont=base+0x468ac7;
 g_gust1_tick_cont=base+0x4d45ea;
 g_gust1_local_cont=base+0x4d17e6;
 g_gust1_world_cont=base+0x4d1806;
 g_gust1_body144_cont=base+0x211429;
 g_gust1_body148_cont=base+0x211489;
 g_gust1_body14c_cont=base+0x2114e9;
 for(i=0;i<7;++i){
  for(j=0;j<12;++j)patch[j]=0x90;patch[0]=0xe9;
  *(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)gust1_patches[i].target-(base+gust1_patches[i].rva+5);
  if(!guide72_patch(base+gust1_patches[i].rva,patch,gust1_patches[i].n)){
   while(i){--i;if(!guide72_patch(base+gust1_patches[i].rva,gust1_patches[i].original,gust1_patches[i].n))m109_atomic_line("GUST1 ROLLBACK_FAILED");}
   g_gust1_failed=1;m109_atomic_line("GUST1 INSTALL_FAILED patch transaction; observers disabled");return;
  }
 }
 g_gust1_installed=1;
 m109_atomic_line("GUST1 199.24.1 INSTALLED passive diagnostic; HOST51 UI baseline; 3s RAM capture per Gust, deferred flush; 8 windows/run; no physics correction");
}
