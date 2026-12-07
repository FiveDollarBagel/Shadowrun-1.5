/* GUST3 /199.24.3: ASLR-aware installation of the GUST2 candidate.
 * Physics math and scope are unchanged from GUST2.
 * Candidate high-FPS normalization of the model-driven
 * projectile impulse path. Scope includes other projectile pushes through
 * this same path; it is not a Gust-only identifier. Below ~33.3 Hz unchanged.
 * Edit only the pending XMM0 scale, never the global simulation clock.
 */
static DWORD g_gust2_installed,g_gust2_failed,g_gust2_pre_cont,g_gust2_post_cont,g_gust2_wake;
static volatile DWORD g_gust2_lock;
static DWORD g_gust2_count,g_gust2_cursor,g_gust2_overflow;
typedef struct {DWORD window,ms,after,changed,owner,identity,body,scale_lo,scale_hi;
 DWORD impulse[3],velocity[3];} GUST2_EVENT;
static GUST2_EVENT g_gust2_events[256];
__declspec(naked) static int CDECL gust2_try_lock(void){__asm{
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [g_gust2_lock],edx
 sete al
 movzx eax,al
 ret
}}
static void CDECL gust2_process(DWORD frame,DWORD body,DWORD fx,DWORD vector,DWORD after){
 DWORD base=g_gust1_base,outer,owner,i,changed=0,now;GUST2_EVENT *e;
 union {double d;DWORD u[2];} scale;
 if(!g_gust2_installed||!base||!mh24_safe(frame,0x54))return;
 /* Exact verified return chain: body -> physical wrapper -> projectile ->
    model-driven force dispatch. No guessed type from velocity/strength. */
 if(*(DWORD*)(ULONG_PTR)(frame+4)!=base+0x211633||
    *(DWORD*)(ULONG_PTR)(frame+0x2c)!=base+0x4d0700||
    *(DWORD*)(ULONG_PTR)(frame+0x50)!=base+0x4ec39e)return;
 outer=*(DWORD*)(ULONG_PTR)frame;if(!mh24_safe(outer,0x10))return;
 owner=*(DWORD*)(ULONG_PTR)(outer+0xc);if(!mh24_safe(owner,8)||*(DWORD*)(ULONG_PTR)owner!=base+0xb5d104)return;
 scale.u[0]=*(DWORD*)(ULONG_PTR)(fx+160);scale.u[1]=*(DWORD*)(ULONG_PTR)(fx+164);
 /* Positive finite scales below 0.9 correspond to dt < 0.03s. Keep 30 FPS
    jitter and slower reference behavior exactly as retail. NaN fails closed. */
 if(!after&&scale.d>0.0&&scale.d<0.9){
  *(DWORD*)(ULONG_PTR)(fx+160)=0;*(DWORD*)(ULONG_PTR)(fx+164)=0x3ff00000;changed=1;
 }
 /* Correction never depends on diagnostics. Capture remains disabled in HD54. */
 if(g_gust1_state!=1||!pGetTickCount||!mh24_safe(body,0x18c)||!mh24_safe(vector,12)||!gust2_try_lock())return;
 now=pGetTickCount();if(now-g_gust1_begin>=3000)goto done;
 if(g_gust2_count==256){++g_gust2_overflow;goto done;}
 e=&g_gust2_events[g_gust2_count++];e->window=g_gust1_window;e->ms=now-g_gust1_begin;
 e->after=after;e->changed=changed;e->owner=owner;e->identity=*(DWORD*)(ULONG_PTR)(owner+4);e->body=body;
 /* Scale is meaningful on PRE only; POST XMM0 is callee-clobbered. */
 e->scale_lo=after?0:scale.u[0];e->scale_hi=after?0:scale.u[1];
 for(i=0;i<3;++i){e->impulse[i]=*(DWORD*)(ULONG_PTR)(vector+i*4);e->velocity[i]=*(DWORD*)(ULONG_PTR)(body+0x180+i*4);}
 done:g_gust2_lock=0;
}
__declspec(noinline) static void gust2_flush(void){DWORD n,i;GUST2_EVENT *e;char line[600],*p;
 if(!g_gust2_installed||g_gust1_state==1||g_gust2_cursor==g_gust2_count||!gust2_try_lock())return;
 for(n=0;n<8&&g_gust2_cursor<g_gust2_count;++n){e=&g_gust2_events[g_gust2_cursor++];
  p=m109_cat(line,e->after?"GUST2 POST":"GUST2 PRE");p=fire1_num(p," window=",e->window);p=fire1_num(p," ms=",e->ms);
  p=fire1_num(p," normalized=",e->changed);p=jump1_hexfield(p," owner=",e->owner);p=jump1_hexfield(p," identity=",e->identity);
  p=jump1_hexfield(p," body_ptr=",e->body);p=jump1_hexfield(p," scale_lo=",e->scale_lo);p=jump1_hexfield(p," scale_hi=",e->scale_hi);
  for(i=0;i<3;++i)p=jump1_hexfield(p,i==0?" impulse_x=":i==1?" impulse_y=":" impulse_z=",e->impulse[i]);
  for(i=0;i<3;++i)p=jump1_hexfield(p,i==0?" velocity_x=":i==1?" velocity_y=":" velocity_z=",e->velocity[i]);
  p=fire1_num(p," overflow=",g_gust2_overflow);*p=0;m109_atomic_line(line);
 }
 g_gust2_lock=0;
}
__declspec(naked) static void gust2_pre_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 mov eax,esp
 lea edx,[ebx+68]
 push 0
 push edx
 push eax
 push dword ptr [ebx+4]
 push dword ptr [ebx+8]
 call gust2_process
 add esp,20
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 cvtpd2ps xmm0,xmm0
 cvtss2sd xmm2,xmm0
 jmp dword ptr [g_gust2_pre_cont]
}}
__declspec(naked) static void gust2_post_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 mov eax,esp
 lea edx,[ebx+52]
 push 1
 push edx
 push eax
 push dword ptr [ebx+4]
 push dword ptr [ebx+8]
 call gust2_process
 add esp,20
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 mov ecx,esi
 call dword ptr [g_gust2_wake]
 jmp dword ptr [g_gust2_post_cont]
}}
static struct {DWORD rva,n;void *target;BYTE original[8];} gust2_patches[]={
 {0x216276,8,(void*)gust2_pre_wrap,{0x66,0x0f,0x5a,0xc0,0xf3,0x0f,0x5a,0xd0}},
 {0x216302,7,(void*)gust2_post_wrap,{0x8b,0xce,0xe8,0xc7,0xc4,0x4a,0x00}}
};
/* Extra signatures protect the frame layout used by the scope guard. */
static struct {DWORD rva,n;BYTE original[16];} gust2_guards[]={
 {0x216200,13,{0x55,0x8b,0xec,0x83,0xe4,0xf0,0x83,0xec,0x2c,0x56,0x8b,0x71,0x18}},
 {0x2115b0,9,{0x83,0xec,0x08,0x8b,0x81,0xa0,0x00,0x00,0x00}},
 {0x21162c,13,{0x8b,0x44,0x24,0x24,0x50,0xff,0xd2,0x5e,0x83,0xc4,0x08,0xc2,0x18}},
 {0x4d06a0,10,{0x83,0xec,0x08,0x8b,0x41,0x1c,0xd9,0x44,0x24,0x20}},
 {0x4d06f5,16,{0x52,0xf3,0x0f,0x11,0x40,0x08,0xe8,0xb0,0x0e,0xd4,0xff,0x83,0xc4,0x08,0xc2,0x18}},
 {0x4d0705,1,{0x00}},
 {0x4ec397,7,{0x8d,0x44,0x24,0x4c,0x50,0xff,0xd2}},
 {0x4ebbf9,3,{0x8b,0x75,0x0c}},
 {0x216252,12,{0x8b,0x0d,0xec,0xde,0x26,0x01,0xf2,0x0f,0x10,0x41,0x40,0xf3}},
 {0x21626e,8,{0xf2,0x0f,0x59,0x05,0x08,0x17,0xf1,0x00}},
 {0xb11708,8,{0x00,0x00,0x00,0x00,0x00,0x00,0x3e,0x40}},
};
static int gust3_signature(DWORD base,DWORD rva,const BYTE *original,DWORD n){
 BYTE expected[16];DWORD i;char line[200],*p;
 if(n>sizeof(expected))return 0;
 for(i=0;i<n;++i)expected[i]=original[i];
 /* Both operand addresses are IMAGE_REL_BASED_HIGHLOW relocation entries
    in the retail PE. Compare relocated values while checking every byte. */
 if(rva==0x216252&&n==12)*(DWORD*)(expected+2)=base+0xe6deec;
 if(rva==0x21626e&&n==8)*(DWORD*)(expected+4)=base+0xb11708;
 if(guide72_signature(base+rva,expected,n))return 1;
 p=m109_cat(line,"GUST3 SIGNATURE_FAILED");p=jump1_hexfield(p," base=",base);
 p=jump1_hexfield(p," rva=",rva);p=fire1_num(p," bytes=",n);*p=0;m109_atomic_line(line);return 0;
}
__declspec(noinline) static void gust2_install(void){DWORD base=g_gust1_base,i,j;BYTE patch[8];
 if(g_gust2_installed||g_gust2_failed||!base)return; /* HD54 installs GUST3 without the passive GUST1 observer. */
 for(i=0;i<sizeof(gust2_guards)/sizeof(gust2_guards[0]);++i)
  if(!gust3_signature(base,gust2_guards[i].rva,gust2_guards[i].original,gust2_guards[i].n))goto fail;
 for(i=0;i<2;++i)if(!gust3_signature(base,gust2_patches[i].rva,gust2_patches[i].original,gust2_patches[i].n))goto fail;
 g_gust2_pre_cont=base+0x21627e;g_gust2_post_cont=base+0x216309;g_gust2_wake=base+0x6c27d0;
 for(i=0;i<2;++i){for(j=0;j<8;++j)patch[j]=0x90;patch[0]=0xe9;
  *(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)gust2_patches[i].target-(base+gust2_patches[i].rva+5);
  if(!guide72_patch(base+gust2_patches[i].rva,patch,gust2_patches[i].n)){
   while(i){--i;if(!guide72_patch(base+gust2_patches[i].rva,gust2_patches[i].original,gust2_patches[i].n))m109_atomic_line("GUST2 ROLLBACK_FAILED");}goto fail;
  }
 }
 g_gust2_installed=1;m109_atomic_line("GUST3 199.24.3 INSTALLED ASLR-aware; projectile impulse correction active; HD54 buffered observer disabled");return;
 fail:g_gust2_failed=1;m109_atomic_line("GUST3 INSTALL_FAILED; correction disabled");
}
