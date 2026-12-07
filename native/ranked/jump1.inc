/* JUMP1 /199.20.1: passive jump input -> native state -> trajectory diagnostics.
 * Based on confirmed FIRE2. No writes to input, biped or physics state.
 * Only actors observed in the human jump command branch are tracked.
 */
static DWORD g_jump1_installed,g_jump1_failed,g_jump1_lines;
static volatile DWORD g_jump1_lock;
static DWORD g_jump1_input_cont,g_jump1_input_skip,g_jump1_request_cont;
static DWORD g_jump1_queue_cont,g_jump1_gate_cont,g_jump1_pre_cont,g_jump1_post_cont,g_jump1_native_update;
typedef struct {
 DWORD pawn,identity,last,begin,inputs,requests,queues,gates,steps,dt_us,launches;
 DWORD changes,ground_steps,air_steps,jump_steps,ground_flag_steps;
 DWORD before,last_log,last_command,flight,start_ms,gate_log;
 float start_y,peak_y;
} JUMP1_SAMPLE;
static JUMP1_SAMPLE g_jump1_samples[16];
__declspec(naked) static int CDECL jump1_try_lock(void){__asm{
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [g_jump1_lock],edx
 sete al
 movzx eax,al
 ret
}}
static JUMP1_SAMPLE *jump1_sample(DWORD pawn,DWORD now,int create){
 DWORD i;JUMP1_SAMPLE *s=0,*available=0;
 for(i=0;i<16;++i){JUMP1_SAMPLE *p=&g_jump1_samples[i];
  if(p->pawn==pawn){s=p;break;}
  if(!available&&(!p->pawn||now-p->last>15000))available=p;
 }
 if(!s){if(!create||!available)return 0;s=available;}
 if(s->pawn!=pawn||s->identity!=*(DWORD*)(ULONG_PTR)(pawn+4)){
  mem_zero(s,sizeof(*s));s->pawn=pawn;s->identity=*(DWORD*)(ULONG_PTR)(pawn+4);s->begin=now;
 }
 s->last=now;return s;
}
static char *jump1_hexfield(char *p,const char *label,DWORD x){p=m109_cat(p,label);return m109_hex(p,x);}
static void jump1_emit(char *line,char *end){*end=0;m109_atomic_line(line);
 if(++g_jump1_lines==2000)m109_atomic_line("JUMP1 LIMIT 2000 lines; restart game for another capture");
}
static char *jump1_header(char *p,const char *name,JUMP1_SAMPLE *s,DWORD now){
 p=m109_cat(p,"JUMP1 ");p=m109_cat(p,name);p=jump1_hexfield(p," pawn=",s->pawn);
 p=jump1_hexfield(p," identity=",s->identity);return fire1_num(p," t_ms=",now);
}
static char *jump1_flags(char *p,DWORD pawn){BYTE *w=(BYTE*)(ULONG_PTR)pawn;
 p=fire1_num(p," pending=",w[0xcd8]);p=fire1_num(p," ground=",w[0xcfc]);
 p=fire1_num(p," support=",w[0x8e8]);p=fire1_num(p," climb=",w[0xcf0]);
 p=jump1_hexfield(p," timer_bits=",*(DWORD*)(w+0xcdc));
 return jump1_hexfield(p," inhibit_bits=",*(DWORD*)(w+0xcd0));
}
static void CDECL jump1_event(DWORD pawn,DWORD event,DWORD a,DWORD b,DWORD c){
 DWORD now;JUMP1_SAMPLE *s;char line[600],*p;
 if(!g_jump1_installed||g_jump1_lines>=2000||!pawn||!pGetTickCount||event>3||!jump1_try_lock())return;
 now=pGetTickCount();s=jump1_sample(pawn,now,event==0);if(!s)goto done;
 if(event==0){++s->inputs;s->last_command=now;}
 if(event==1){++s->requests;s->gate_log=now-100;}
 if(event==2)++s->queues;
 if(event==3){if(!*(BYTE*)(ULONG_PTR)(pawn+0xcd8))goto done;++s->gates;
  if(now-s->gate_log<100)goto done;s->gate_log=now;
 }
 p=jump1_header(line,event==0?"INPUT":event==1?"REQUEST":event==2?"QUEUE":"GATE",s,now);
 p=jump1_flags(p,pawn);
 if(event==0){p=fire1_num(p," bl=",a&255);p=fire1_num(p," cl=",b&255);p=fire1_num(p," event_arg=",c);}
 if(event==3){DWORD ctx=*(DWORD*)(ULONG_PTR)(a+0x4c);
  p=fire1_num(p," state=",*(DWORD*)(ULONG_PTR)(ctx+0xc));p=jump1_hexfield(p," dt_bits=",b);
 }
 jump1_emit(line,p);
 done:g_jump1_lock=0;
}
static void jump1_window(JUMP1_SAMPLE *s,DWORD now){char line[450],*p=jump1_header(line,"WINDOW",s,now);
 p=fire1_num(p," ms=",now-s->begin);p=fire1_num(p," inputs=",s->inputs);
 p=fire1_num(p," requests=",s->requests);p=fire1_num(p," queues=",s->queues);p=fire1_num(p," pending_gates=",s->gates);
 p=fire1_num(p," physics_steps=",s->steps);p=fire1_num(p," dt_us=",s->dt_us);p=fire1_num(p," launches=",s->launches);
 p=fire1_num(p," state_changes=",s->changes);p=fire1_num(p," ground_steps=",s->ground_steps);
 p=fire1_num(p," air_steps=",s->air_steps);p=fire1_num(p," jump_steps=",s->jump_steps);p=fire1_num(p," ground_flag_steps=",s->ground_flag_steps);
 jump1_emit(line,p);s->begin=now;s->inputs=s->requests=s->queues=s->gates=s->steps=s->dt_us=s->launches=0;
 s->changes=s->ground_steps=s->air_steps=s->jump_steps=s->ground_flag_steps=0;
}
static void CDECL jump1_phys(DWORD pawn,DWORD controller,DWORD input,DWORD output,DWORD after){
 JUMP1_SAMPLE *s;DWORD now,state,ctx;BYTE *in=(BYTE*)(ULONG_PTR)input;char line[850],*p;
 union{float f;DWORD u;} y,rise;DWORD launch;
 if(!g_jump1_installed||g_jump1_lines>=2000||!pawn||!pGetTickCount||!jump1_try_lock())return;
 now=pGetTickCount();s=jump1_sample(pawn,now,0);if(!s)goto done;
 ctx=*(DWORD*)(ULONG_PTR)(controller+0x4c);state=*(DWORD*)(ULONG_PTR)(ctx+0xc);
 if(!after){s->before=state;++s->steps;s->dt_us+=fire1_us(*(DWORD*)(in+0x68));
  if(state==0)++s->ground_steps;if(state==1)++s->jump_steps;if(state==2)++s->air_steps;
  if(*(BYTE*)(ULONG_PTR)(pawn+0xcfc))++s->ground_flag_steps;goto done;
 }
 if(s->before!=state)++s->changes;
 y.f=*(float*)(in+0x74);launch=s->before==1&&state==2;
 if(launch){++s->launches;s->flight=1;s->start_ms=now;s->start_y=y.f;s->peak_y=y.f;}
 if(s->flight&&y.f>s->peak_y)s->peak_y=y.f;
 if(launch||(s->before!=state&&state==1)||in[8]||((s->before!=state||s->flight||now-s->last_command<1200)&&now-s->last_log>=100)){
  s->last_log=now;p=jump1_header(line,"PHYS",s,now);
  p=fire1_num(p," before=",s->before);p=fire1_num(p," after=",state);p=fire1_num(p," jump=",in[8]);
  p=jump1_flags(p,pawn);p=jump1_hexfield(p," dt_bits=",*(DWORD*)(in+0x68));
  p=jump1_hexfield(p," y_bits=",y.u);p=jump1_hexfield(p," vy_in_bits=",*(DWORD*)(in+0x84));
  p=jump1_hexfield(p," vy_out_bits=",*(DWORD*)(ULONG_PTR)(output+4));
  p=jump1_hexfield(p," gravity_y_bits=",*(DWORD*)(in+0x94));
  p=jump1_hexfield(p," target_h_bits=",*(DWORD*)(ULONG_PTR)(*(DWORD*)(ULONG_PTR)(controller+0x58)+8));
  jump1_emit(line,p);
 }
 if(s->flight&&state==0&&now-s->start_ms>100&&g_jump1_lines<2000){
  rise.f=s->peak_y-s->start_y;p=jump1_header(line,"FLIGHT",s,now);
  p=fire1_num(p," ms=",now-s->start_ms);p=jump1_hexfield(p," rise_bits=",rise.u);
  rise.f=y.f-s->start_y;p=jump1_hexfield(p," end_delta_bits=",rise.u);jump1_emit(line,p);s->flight=0;
 }
 if(now-s->begin>=2000&&g_jump1_lines<2000)jump1_window(s,now);
 done:g_jump1_lock=0;
}

__declspec(naked) static void jump1_input_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push dword ptr [ebx+4]
 call jump2_select
 add esp,4
 mov eax,dword ptr [ebx+132]
 push eax
 push dword ptr [ebx+24]
 push dword ptr [ebx+16]
 push 0
 push dword ptr [ebx+4]
 call jump1_event
 add esp,20
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 test bl,bl
 jz input_skip
 jmp dword ptr [g_jump1_input_cont]
input_skip:
 jmp dword ptr [g_jump1_input_skip]
}}

__declspec(naked) static void jump1_request_wrap(void){__asm{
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
 push esi
 call jump1_event
 add esp,20
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 movss xmm0,dword ptr [esi+0xcd0]
 jmp dword ptr [g_jump1_request_cont]
}}

__declspec(naked) static void jump1_queue_wrap(void){__asm{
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
 push 2
 push esi
 call jump1_event
 add esp,20
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 mov byte ptr [esi+0xcd8],1
 jmp dword ptr [g_jump1_queue_cont]
}}

__declspec(naked) static void jump1_gate_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push 0
 push dword ptr [ebp+8]
 push dword ptr [ebx+16]
 push 3
 push esi
 call jump1_event
 add esp,20
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 cmp byte ptr [esi+0xcd8],0
 jmp dword ptr [g_jump1_gate_cont]
}}

__declspec(naked) static void jump1_pre_wrap(void){__asm{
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
 push dword ptr [ebx+16]
 push esi
 call jump1_phys
 add esp,20
 push dword ptr [ebx+40]
 push dword ptr [ebx+36]
 push dword ptr [ebx+16]
 push esi
 call jump2_pre
 add esp,16
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 call dword ptr [g_jump1_native_update]
 jmp dword ptr [g_jump1_pre_cont]
}}

__declspec(naked) static void jump1_post_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 lea eax,[ebx+248]
 push eax
 lea eax,[ebx+280]
 push eax
 push dword ptr [ebx+16]
 push esi
 call jump2_post
 add esp,16
 push 1
 lea eax,[ebx+248]
 push eax
 lea eax,[ebx+280]
 push eax
 push dword ptr [ebx+16]
 push esi
 call jump1_phys
 add esp,20
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 cmp byte ptr [esi+0xcfc],0
 jmp dword ptr [g_jump1_post_cont]
}}

static struct {DWORD rva,n;void *target;BYTE original[8];} jump1_patches[]={
 {0x39b92d,8,(void*)jump1_input_wrap,{0x84,0xdb,0x0f,0x84,0xa0,0x08,0x00,0x00}},
 {0x3ad026,8,(void*)jump1_request_wrap,{0xf3,0x0f,0x10,0x86,0xd0,0x0c,0x00,0x00}},
 {0x3ad24b,7,(void*)jump1_queue_wrap,{0xc6,0x86,0xd8,0x0c,0x00,0x00,0x01}},
 {0x3b72d4,7,(void*)jump1_gate_wrap,{0x80,0xbe,0xd8,0x0c,0x00,0x00,0x00}},
 {0x3b830f,5,(void*)jump1_pre_wrap,{0xe8,0x3c,0xd6,0x3a,0x00}},
 {0x3b8314,7,(void*)jump1_post_wrap,{0x80,0xbe,0xfc,0x0c,0x00,0x00,0x00}},
};
static void jump1_install(void){DWORD base=ct_title_base(),i,j;BYTE patch[8];
 if(g_jump1_installed||g_jump1_failed||!base||!g_fire2_enabled||!g_guide72_flush)return;
 for(i=0;i<6;++i)if(!guide72_signature(base+jump1_patches[i].rva,jump1_patches[i].original,jump1_patches[i].n)){
  g_jump1_failed=1;m109_atomic_line("JUMP1 INSTALL_FAILED signature mismatch; jumping unchanged");return;
 }
 g_jump1_input_cont=base+0x39b935;
 g_jump1_request_cont=base+0x3ad02e;
 g_jump1_queue_cont=base+0x3ad252;
 g_jump1_gate_cont=base+0x3b72db;
 g_jump1_pre_cont=base+0x3b8314;
 g_jump1_post_cont=base+0x3b831b;
 g_jump1_input_skip=base+0x39c1d5;g_jump1_native_update=base+0x765950;
 for(i=0;i<6;++i){
  for(j=0;j<8;++j)patch[j]=0x90;patch[0]=0xe9;
  *(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)jump1_patches[i].target-(base+jump1_patches[i].rva+5);
  if(!guide72_patch(base+jump1_patches[i].rva,patch,jump1_patches[i].n)){
   while(i){--i;if(!guide72_patch(base+jump1_patches[i].rva,jump1_patches[i].original,jump1_patches[i].n))m109_atomic_line("JUMP1 ROLLBACK_FAILED");}
   g_jump1_failed=1;m109_atomic_line("JUMP1 INSTALL_FAILED patch transaction");return;
  }
 }
 g_jump1_installed=1;g_jump2_enabled=1;
 m109_atomic_line("JUMP3 199.20.3 INSTALLED moving slope takeoff correction; 30 FPS reference height; FIRE2 baseline");
}
