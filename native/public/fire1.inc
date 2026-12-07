/* FIRE1 timing census retained in FIRE2 /199.19.2 on the confirmed FOV8 baseline.
 * The census is passive; visual/shot wrappers also invoke the FIRE2 corrections.
 * Five complete retail instruction spans are replayed or replaced as documented.
 * The shared +42C guard is rearmed by simulation and consumed by either the
 * fire-request cooldown helper or its visual-update inline copy.
 */
typedef struct {
 DWORD weapon,owner,definition,begin,last;
 DWORD visual,request,simulation,shots,visual_used,request_used;
 DWORD visual_us,request_us,simulation_us,consumed_us,invalid;
 DWORD shot_first,shot_last,gaps,gap_ms,min_gap,max_gap;
 DWORD remaining_us,interval_us,carry_us;
} FIRE1_SAMPLE;
static FIRE1_SAMPLE g_fire1_samples[128];
static volatile DWORD g_fire1_lock;
static DWORD g_fire1_base,g_fire1_installed,g_fire1_lines,g_fire1_failed;
static DWORD g_fire1_visual_cont,g_fire1_request_cont,g_fire1_sim_cont,g_fire1_shot_cont;

__declspec(naked) static int CDECL fire1_try_lock(void){__asm{
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [g_fire1_lock],edx
 sete al
 movzx eax,al
 ret
}}
static DWORD fire1_us(DWORD bits){union {DWORD u;float f;} v;v.u=bits;
 if((bits&0x80000000UL)||bits>=0x40a00000UL)return 0;
 return (DWORD)(v.f*1000000.0f+0.5f);
}
static char *fire1_num(char *p,const char *name,DWORD value){char v[16];p=m109_cat(p,name);u32dec(v,value);return m109_cat(p,v);}
static void fire1_emit(FIRE1_SAMPLE *s,DWORD now){char line[850],*p=line;
 p=m109_cat(p,"FIRE1 WINDOW weapon=");p=m109_hex(p,s->weapon);
 p=m109_cat(p," owner=");p=m109_hex(p,s->owner);
 p=m109_cat(p," definition=");p=m109_hex(p,s->definition);
 p=fire1_num(p," ms=",now-s->begin);
 p=fire1_num(p," visual=",s->visual);p=fire1_num(p," requests=",s->request);
 p=fire1_num(p," simulation=",s->simulation);p=fire1_num(p," shots=",s->shots);
 p=fire1_num(p," visual_used=",s->visual_used);p=fire1_num(p," request_used=",s->request_used);
 p=fire1_num(p," visual_us=",s->visual_us);p=fire1_num(p," request_us=",s->request_us);
 p=fire1_num(p," simulation_us=",s->simulation_us);p=fire1_num(p," consumed_us=",s->consumed_us);
 p=fire1_num(p," shot_span_ms=",s->shot_last-s->shot_first);
 p=fire1_num(p," gaps=",s->gaps);p=fire1_num(p," gap_ms=",s->gap_ms);
 p=fire1_num(p," min_gap_ms=",s->min_gap);p=fire1_num(p," max_gap_ms=",s->max_gap);
 p=fire1_num(p," remaining_us=",s->remaining_us);p=fire1_num(p," interval_us=",s->interval_us);
 p=fire1_num(p," carry_us=",s->carry_us);p=fire1_num(p," invalid_dt=",s->invalid);
 *p=0;m109_atomic_line(line);
 if(++g_fire1_lines==512)m109_atomic_line("FIRE1 LIMIT reached512 windows; restart game for another timing run");
}
static void CDECL fire1_note(DWORD weapon,DWORD event,DWORD dtbits){
 FIRE1_SAMPLE *s;DWORD now,owner,definition,us,pending,remaining,gap,i;BYTE *w=(BYTE*)(ULONG_PTR)weapon;
 if(!g_fire1_installed||g_fire1_lines>=512||event>3||!weapon||!pGetTickCount)return;
 if(!fire1_try_lock())return; /* No waiting or recursive logging on a gameplay thread. */
 now=pGetTickCount();owner=*(DWORD*)(w+0x44c);definition=*(DWORD*)(w+0x1c);
 i=((weapon>>4)^(weapon>>12))&127;s=&g_fire1_samples[i];
 if(s->weapon!=weapon||s->owner!=owner||s->definition!=definition||now-s->last>5000){
  mem_zero(s,sizeof(*s));s->weapon=weapon;s->owner=owner;s->definition=definition;s->begin=now;
 }
 s->last=now;us=fire1_us(dtbits);pending=w[0x42c];remaining=*(DWORD*)(w+0x438);
 s->remaining_us=fire1_us(remaining);s->interval_us=fire1_us(*(DWORD*)(w+0x458));
 s->carry_us=fire1_us(*(DWORD*)(w+0x43c));
 if(event<3&&((dtbits&0x80000000UL)||dtbits>=0x40a00000UL))++s->invalid;
 if(event==0){++s->visual;s->visual_us+=us;if(pending&&(remaining&0x7fffffffUL)){++s->visual_used;s->consumed_us+=us;}}
 if(event==1){++s->request;s->request_us+=us;if(pending&&(remaining&0x7fffffffUL)){++s->request_used;s->consumed_us+=us;}}
 if(event==2){++s->simulation;s->simulation_us+=us;}
 if(event==3){
  if(!s->shots)s->shot_first=now;
  else {gap=now-s->shot_last;s->gap_ms+=gap;if(!s->gaps||gap<s->min_gap)s->min_gap=gap;if(gap>s->max_gap)s->max_gap=gap;++s->gaps;}
  s->shot_last=now;++s->shots;
 }
 if(now-s->begin>=2000){
  if(s->request||s->shots)fire1_emit(s,now);
  mem_zero(s,sizeof(*s));s->weapon=weapon;s->owner=owner;s->definition=definition;s->begin=now;s->last=now;
 }
 g_fire1_lock=0;
}

/* pushfd/pushad + aligned FXSAVE preserve flags, GPRs, x87 and all SSE state. */
__declspec(naked) static void fire1_visual_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 sub esp,4
 movss dword ptr [esp],xmm4
 push 0
 push esi
 call fire1_note
 add esp,12
 fninit
 push dword ptr [esp+224]
 push dword ptr [ebx+16]
 push ebp
 push esi
 call fire2_tick
 add esp,16
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 cmp byte ptr [esi+0x42c],dl
 jmp dword ptr [g_fire1_visual_cont]
}}
__declspec(naked) static void fire1_request_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push dword ptr [ebx+40]
 push 1
 push ecx
 call fire1_note
 add esp,12
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 cmp byte ptr [ecx+0x42c],0
 jmp dword ptr [g_fire1_request_cont]
}}
__declspec(naked) static void fire1_sim_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push dword ptr [ebp+0x10]
 push 2
 push esi
 call fire1_note
 add esp,12
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 mov byte ptr [esi+0x42c],1
 jmp dword ptr [g_fire1_sim_cont]
}}
__declspec(naked) static void fire1_shot_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push 0
 push 3
 push dword ptr [ebx+16]
 call fire1_note
 add esp,12
 fninit
 push dword ptr [ebx+16]
 call fire2_shot
 add esp,4
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 fld dword ptr [ebx+0x458]
 jmp dword ptr [g_fire1_shot_cont]
}}
static struct {DWORD rva,n;void *target;BYTE original[8];} fire1_patches[]={
 {0x492a65,6,(void*)fire1_visual_wrap,{0x38,0x96,0x2c,0x04,0,0}},
 {0x487840,7,(void*)fire1_request_wrap,{0x80,0xb9,0x2c,0x04,0,0,0}},
 {0x497db0,7,(void*)fire1_sim_wrap,{0xc6,0x86,0x2c,0x04,0,0,1}},
 {0x494ee5,6,(void*)fire1_shot_wrap,{0xd9,0x83,0x58,0x04,0,0}},
 {0x492ad5,7,(void*)fire2_spin_wrap,{0x80,0xbe,0x23,0x04,0,0,0}},
};
static void fire1_install(void){DWORD base=ct_title_base(),i,j;BYTE patch[8];
 if(g_fire1_installed||g_fire1_failed||!base||!g_guide72_flush||!g_fov_installed)return;
 for(i=0;i<5;++i)if(!guide72_signature(base+fire1_patches[i].rva,fire1_patches[i].original,fire1_patches[i].n)){
  g_fire1_failed=1;m109_atomic_line("FIRE1 INSTALL_FAILED signature mismatch; weapon code unchanged");return;
 }
 g_fire1_base=base;g_fire1_visual_cont=base+0x492a6b;g_fire1_request_cont=base+0x487847;
 g_fire1_sim_cont=base+0x497db7;g_fire1_shot_cont=base+0x494eeb;
 g_fire2_spin_cont=base+0x492adc;
 for(i=0;i<5;++i){
  for(j=0;j<8;++j)patch[j]=0x90;patch[0]=0xe9;
  *(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)fire1_patches[i].target-(base+fire1_patches[i].rva+5);
  if(!guide72_patch(base+fire1_patches[i].rva,patch,fire1_patches[i].n)){
   while(i){--i;if(!guide72_patch(base+fire1_patches[i].rva,fire1_patches[i].original,fire1_patches[i].n))m109_atomic_line("FIRE1 ROLLBACK_FAILED");}
   g_fire1_failed=1;m109_atomic_line("FIRE1 INSTALL_FAILED patch transaction");return;
  }
 }
 g_fire1_installed=1;g_fire2_enabled=1;
 m109_atomic_line("FIRE3 199.21.9 INSTALLED reserve-zero-safe minigun spin + bounded fire wait credit; FIRE2 timing baseline preserved");
}
