/* KBM8: thirteen display-only instances of the retail slot renderer.
 * Real Human slots, models, race/essence state and gameplay are never written.
 * The native render routine is relocated privately, including its jump tables.
 * Its Human lookup alone reads a private snapshot containing the displayed item.
 * Native commands are captured on this thread, cropped and moved to the bar.
 */
#include "kbm5_native_template.inc"
#define KBM5_N 13
#define KBM5_Q 256
#define KBM5_PTR(p) ((void*)(ULONG_PTR)(p))
typedef void (__attribute__((thiscall)) *KBM5_RENDER)(void*);
typedef DWORD (__attribute__((thiscall)) *KBM5_ALLOC_CMD)(void*);
typedef void (__attribute__((thiscall)) *KBM5_SUBMIT)(void*,DWORD);
typedef void (__attribute__((thiscall)) *KBM5_COMMAND)(void*,float*,float*,float*,float,void*,void*);
typedef void (__attribute__((thiscall)) *KBM5_SPRITE)(void*,float*,float*,void*,DWORD,DWORD,float);
typedef void (__attribute__((thiscall)) *KBM5_TINTSPRITE)(void*,float*,float*,float*,DWORD,DWORD,void*,float);
typedef void* (STDCALL *KBM5_ALLOC)(void*,DWORD,DWORD,DWORD);
static const KBM4_ITEM kbm5_items[KBM5_N]={
 {0,1,4},{0,5,3},{0,3,2},{0,4,8},{0,2,0},{0,6,1},{0,0,5},
 {1,19,10},{1,11,9},{1,14,12},{1,16,11},
 {2,1,6},{2,0,7}};
static DWORD g_kbm5_installed,g_kbm5_attempted,g_kbm5_entry_cont,g_kbm5_queue_cont,g_kbm5_state_cont;
static DWORD g_kbm5_private,g_kbm5_submit,g_kbm5_capture,g_kbm5_thread,g_kbm5_role,g_kbm5_count,g_kbm5_overflow;
static DWORD g_kbm5_current_icon,g_kbm5_current_owned,g_kbm5_hide_view,g_kbm5_hide_tick;
static volatile DWORD g_kbm5_busy;
static DWORD g_kbm5_identity,g_kbm5_source_view;
/* Applies a compact multiplier to the existing KBM5 icon-size setting. The
 * default shrinks 6%-height KBM5 cells to approximately 5%, even when a
 * player retains the old shadowrun_kbm.ini with BarSizePercent=6. */
static DWORD g_kbm6_compact=83;
/* KBM7 placement: avoid any per-tile gaps, compensating for native texture
 * transparent gutters. Preserve precisely two breaks at magic/tech and
 * tech/throwables. Existing KBM6 configs remain compatible. */
static DWORD g_kbm7_flush_top=1,g_kbm7_overlap=5,g_kbm7_group_gap=0;
/* KBM8: expand outside the icon-quad bounds and draw OUTWARD, so the
 * gold stroke hugs the pale inset tile edge without painting over its icon.
 * Calibration knob defaults to 7%, observed from a 2048x1152 KBM7 capture. */
static DWORD g_kbm8_outline_expand=7;
static DWORD g_kbm8_retail_ineligible;
static DWORD g_kbm5_commands[KBM5_Q],g_kbm5_roles[KBM5_Q];
static DWORD g_kbm10_batch_roles[KBM5_N][KBM5_Q];
static DWORD g_kbm5_batch[KBM5_N][KBM5_Q],g_kbm5_batch_count[KBM5_N],g_kbm5_batch_frame[KBM5_N];
static DWORD g_kbm5_controls[KBM5_N][0x190/4],g_kbm5_human[0x694/4],g_kbm5_frames[16*0x44/4];
static DWORD g_kbm5_seen,g_kbm5_success,g_kbm5_owned,g_kbm5_equipped,g_kbm5_missing,g_kbm5_gate,g_kbm5_pending,g_kbm5_log_tick;
static float g_kbm5_source_bounds[4],g_kbm5_cell[2];
static float g_kbm7_layout[5]; /* left,top,advance,group break,total width */
static void kbm5_copy(void *dst,const void *src,DWORD n){DWORD i;for(i=0;i<n;++i)((BYTE*)dst)[i]=((const BYTE*)src)[i];}
static int kbm5_lock(void){DWORD old;__asm{
 mov eax,1
 xchg eax,dword ptr [g_kbm5_busy]
 mov old,eax
}return old==0;}
static void kbm5_hide_command(DWORD cmd){
 DWORD i,type=kbm1_u32(cmd+0x8c);
 if(type==1){for(i=0;i<4;++i)*(float*)KBM5_PTR(cmd+0x2c+i*16)=0.0f;}
 else if(type==3)*(float*)KBM5_PTR(cmd+0x1c)=0.0f;
}
#include "kbm10_badge_trace.inc"
#include "kbm18_prompt_panel.inc"
static int CDECL kbm5_capture_command(DWORD cmd,DWORD *saved){
 if(!g_kbm5_capture){kbm18_panel_command(cmd);kbm10_trace_badge(cmd,saved);return 0;}
 if(!pGetCurrentThreadId||pGetCurrentThreadId()!=g_kbm5_thread)return 0;
 if(!guide72_range(cmd,0xa0,1))return 0;
 if(g_kbm5_count<KBM5_Q){g_kbm5_commands[g_kbm5_count]=cmd;g_kbm5_roles[g_kbm5_count++]=g_kbm5_role;return 1;}
 /* Overflow commands still enter the native queue, invisibly, for normal cleanup. */
 ++g_kbm5_overflow;kbm5_hide_command(cmd);return 0;
}
__declspec(naked) static void kbm5_queue_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push dword ptr [ebx+40]
 call kbm5_capture_command
 add esp,8
 test eax,eax
 jz original
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 ret 4
original:
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 push esi
 push edi
 mov esi,ecx
 lea edi,[esi+88]
 jmp dword ptr [g_kbm5_queue_cont]
}}
static void __attribute__((thiscall)) kbm5_icon(void *self,float *a,float *b,float *c,float *d,float *color,void *view,float sat){
 g_kbm5_role=1;((KBM4_ICON)(ULONG_PTR)(g_kbm1_base+0x389d50))(self,a,b,c,d,color,view,sat);g_kbm5_role=0;
}
static void __attribute__((thiscall)) kbm5_dots(void *self,float *p,float *s,void *view,DWORD x,DWORD y,float f){
 g_kbm5_role=2;((KBM5_SPRITE)(ULONG_PTR)(g_kbm1_base+0x38ad20))(self,p,s,view,x,y,f);g_kbm5_role=0;
}
static void __attribute__((thiscall)) kbm5_tintdots(void *self,float *p,float *s,float *c,DWORD x,DWORD y,void *view,float f){
 g_kbm5_role=2;((KBM5_TINTSPRITE)(ULONG_PTR)(g_kbm1_base+0x389fc0))(self,p,s,c,x,y,view,f);g_kbm5_role=0;
}
static void __attribute__((thiscall)) kbm5_charge(void *view,float *p,float *s,float *c){
 g_kbm5_role=3;((KBM4_RECT)(ULONG_PTR)(g_kbm1_base+0x38bf50))(view,p,s,c);g_kbm5_role=0;
}
/* Native code normally omits an icon if the slot's model does not exist.
 * Display the same asset with its native unavailable colour for unpurchased items.
 * Only the private renderer's saved EBX and local available/active flags change. */
static void CDECL kbm5_unowned(DWORD *saved){
 DWORD sp=saved[3]+4;
 if(!g_kbm5_current_owned){saved[4]=g_kbm5_current_icon;*(BYTE*)KBM5_PTR(sp+0x1a)=0;*(BYTE*)KBM5_PTR(sp+0x1b)=0;}
}
__declspec(naked) static void kbm5_state_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 call kbm5_unowned
 add esp,4
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 movss xmm2,dword ptr [esp+36]
 jmp dword ptr [g_kbm5_state_cont]
}}
static int kbm5_bounds(DWORD cmd,float *b){
 DWORD i;float *p=(float*)KBM5_PTR(cmd);
 if(kbm1_u32(cmd+0x8c)!=1)return 0;
 for(i=0;i<8;++i)if(!kbm4_finite(p[i]))return 0;
 b[0]=b[2]=p[0];b[1]=b[3]=p[1];
 for(i=1;i<4;++i){if(p[i*2]<b[0])b[0]=p[i*2];if(p[i*2]>b[2])b[2]=p[i*2];if(p[i*2+1]<b[1])b[1]=p[i*2+1];if(p[i*2+1]>b[3])b[3]=p[i*2+1];}
 return b[2]>b[0]&&b[3]>b[1];
}
/* Clip the native quad, interpolating its original texture coordinates/colours.
 * HUD slot art uses axis-aligned quads. Reject unexpected geometry transparently. */
static int kbm5_clip(DWORD cmd,float *clip){
 float b[4],l,t,r,bt,tx[4],ty[4],oldp[8],olduv[8],oldc[16];DWORD i,j;
 float *p=(float*)KBM5_PTR(cmd),*uv=(float*)KBM5_PTR(cmd+0x60),*c=(float*)KBM5_PTR(cmd+0x20);
 if(!kbm5_bounds(cmd,b))return 0;
 if(p[0]!=p[6]||p[2]!=p[4]||p[1]!=p[3]||p[5]!=p[7]||p[2]<=p[0]||p[5]<=p[1])return 0;
 l=b[0]>clip[0]?b[0]:clip[0];t=b[1]>clip[1]?b[1]:clip[1];r=b[2]<clip[2]?b[2]:clip[2];bt=b[3]<clip[3]?b[3]:clip[3];
 if(r<=l||bt<=t)return 0;
 for(i=0;i<8;++i){oldp[i]=p[i];olduv[i]=uv[i];}for(i=0;i<16;++i)oldc[i]=c[i];
 tx[0]=tx[3]=(l-b[0])/(b[2]-b[0]);tx[1]=tx[2]=(r-b[0])/(b[2]-b[0]);
 ty[0]=ty[1]=(t-b[1])/(b[3]-b[1]);ty[2]=ty[3]=(bt-b[1])/(b[3]-b[1]);
 p[0]=p[6]=l;p[2]=p[4]=r;p[1]=p[3]=t;p[5]=p[7]=bt;
 for(i=0;i<4;++i){
  float a=(1-tx[i])*(1-ty[i]),bb=tx[i]*(1-ty[i]),cc=tx[i]*ty[i],d=(1-tx[i])*ty[i];
  for(j=0;j<2;++j)uv[i*2+j]=a*olduv[j]+bb*olduv[2+j]+cc*olduv[4+j]+d*olduv[6+j];
  for(j=0;j<4;++j)c[i*4+j]=a*oldc[j]+bb*oldc[4+j]+cc*oldc[8+j]+d*oldc[12+j];
 }
 return 1;
}
/* Keep the enclosing native square plus its dot column. Separate left tabs do
 * not intersect the icon square and cannot enlarge these content bounds.
 * Keep the measured enclosing frame intact; do not invent a frame margin. */
static int kbm5_measure(float *out,DWORD *frame_out){
 DWORD i,found=0;float icon[4],b[4],iw,ih,area,best=0;
 for(i=0;i<g_kbm5_count;++i)if(g_kbm5_roles[i]==1&&kbm5_bounds(g_kbm5_commands[i],icon)){found=1;break;}
 if(!found)return 0;
 iw=icon[2]-icon[0];ih=icon[3]-icon[1];for(i=0;i<4;++i)out[i]=icon[i];*frame_out=0;
 for(i=0;i<g_kbm5_count;++i){
  if(g_kbm5_roles[i]!=0||!kbm5_bounds(g_kbm5_commands[i],b))continue;
  if(b[0]>icon[0]+iw*0.1f||b[2]<icon[2]-iw*0.1f||b[1]>icon[1]+ih*0.1f||b[3]<icon[3]-ih*0.1f)continue;
  if(b[2]-b[0]>iw*2||b[3]-b[1]>ih*2)continue;
  area=(b[2]-b[0])*(b[3]-b[1]);if(area>best){best=area;*frame_out=g_kbm5_commands[i];}
  if(b[0]<out[0])out[0]=b[0];if(b[1]<out[1])out[1]=b[1];if(b[2]>out[2])out[2]=b[2];if(b[3]>out[3])out[3]=b[3];
 }
 if(!*frame_out)return 0;
 for(i=0;i<g_kbm5_count;++i)if(g_kbm5_roles[i]==2&&kbm5_bounds(g_kbm5_commands[i],b)){
  if(b[0]<out[0])out[0]=b[0];if(b[1]<out[1])out[1]=b[1];
  if(b[2]>out[2])out[2]=b[2];if(b[3]>out[3])out[3]=b[3];
 }
 return out[2]-out[0]<=iw*2&&out[3]>out[1];
}
static void kbm5_submit_all(int hide){DWORD i;g_kbm5_capture=0;for(i=0;i<g_kbm5_count;++i){if(hide)kbm5_hide_command(g_kbm5_commands[i]);((KBM5_SUBMIT)(ULONG_PTR)g_kbm5_submit)(KBM5_PTR(kbm1_u32(g_kbm1_base+0x1542c18)),g_kbm5_commands[i]);}g_kbm5_count=0;}
static void kbm5_transform(DWORD cmd,float *source,float x,float y,float scale,DWORD owned){
 DWORD i;float *p=(float*)KBM5_PTR(cmd);
 if(kbm1_u32(cmd+0x8c)!=1||!kbm5_clip(cmd,source)){kbm5_hide_command(cmd);return;}
 for(i=0;i<4;++i){p[i*2]=x+(p[i*2]-source[0])*scale;p[i*2+1]=y+(p[i*2+1]-source[1])*scale;}
 if(!owned){for(i=0;i<4;++i)*(float*)KBM5_PTR(cmd+0x2c+i*16)*=0.40f;*(float*)KBM5_PTR(cmd+0x90)=0.0f;}
}
/* The actual KBM equipment allowlist, for visual purposes only.
 * Smoke is magic ID 4; four passive/equipped techs occupy ID 19,11,14,16.
 * All other spells and both throwables are DIRECT-CAST ONLY.  Do not alter
 * native Human slots here: KBM5 is a render observer, and modifying native
 * equipment would bypass essence-lock/unlock and break controller semantics.
 */
static int kbm8_equippable(const KBM4_ITEM *item){
 return (item->category==0&&item->id==4)||
        (item->category==1&&(item->id==19||item->id==11||item->id==14||item->id==16));
}
/* Outline the native symbol's alpha silhouette. Eight shifted copies use
 * the exact icon texture/UV, behind the untouched original icon command.
 * The constructor retains the texture normally; no raw command copies or
 * rectangles, and no alteration of native activation animation/state. */
static void kbm10_icon_outline(DWORD view,DWORD icon){
 static const float directions[8][2]={{-1,0},{1,0},{0,-1},{0,1},{-.7071f,-.7071f},{.7071f,-.7071f},{-.7071f,.7071f},{.7071f,.7071f}};
 DWORD i,j,cmd,pool=kbm1_u32(g_kbm1_base+0x1542c18);float b[4],xy[8],rgba[16],radius;
 if(!kbm5_bounds(icon,b)||!kbm1_u32(icon+0x80))return;
 radius=(b[3]-b[1])*0.035f;if(radius<1.0f)radius=1.0f;
 for(i=0;i<4;++i){rgba[i*4]=1.0f;rgba[i*4+1]=0.74f;rgba[i*4+2]=0.22f;rgba[i*4+3]=0.96f;}
 for(i=0;i<8;++i){
  for(j=0;j<4;++j){xy[j*2]=kbm4_float(icon+j*8)+directions[i][0]*radius;xy[j*2+1]=kbm4_float(icon+j*8+4)+directions[i][1]*radius;}
  cmd=((KBM5_ALLOC_CMD)(ULONG_PTR)(g_kbm1_base+0x2fb5a0))(KBM5_PTR(pool));if(!cmd)return;
  ((KBM5_COMMAND)(ULONG_PTR)(g_kbm1_base+0x3899e0))(KBM5_PTR(cmd),xy,rgba,(float*)KBM5_PTR(icon+0x60),1.0f,KBM5_PTR(icon+0x80),KBM5_PTR(view));
  ((KBM5_SUBMIT)(ULONG_PTR)g_kbm5_submit)(KBM5_PTR(pool),cmd);
 }
}
static void kbm5_draw_cell(DWORD view,DWORD frame,float *source,float x,float y,float scale,DWORD owned,DWORD equipped,float *active){
 DWORD i; (void)frame;(void)active;
 g_kbm5_capture=0;
 for(i=0;i<g_kbm5_count;++i){
  kbm5_transform(g_kbm5_commands[i],source,x,y,scale,owned);
  if(owned&&equipped&&g_kbm5_roles[i]==1)kbm10_icon_outline(view,g_kbm5_commands[i]);
  ((KBM5_SUBMIT)(ULONG_PTR)g_kbm5_submit)(KBM5_PTR(kbm1_u32(g_kbm1_base+0x1542c18)),g_kbm5_commands[i]);
 }
 g_kbm5_count=0;
}
#include "kbm25_hud.inc"
#include "cash1_hud.inc"
static void kbm5_capture_cell(DWORD control,DWORD human,DWORD index,DWORD icon,DWORD owned){
 DWORD i,c=(DWORD)(ULONG_PTR)g_kbm5_controls[index],framecount=(kbm1_u32(control+0x164)-kbm1_u32(control+0x160))/0x44;
 BYTE animation[24];kbm5_copy(animation,KBM5_PTR(c+0x16c),24);kbm5_copy(KBM5_PTR(c),KBM5_PTR(control),0x190);kbm5_copy(KBM5_PTR(c+0x16c),animation,24);
 kbm5_copy(g_kbm5_human,KBM5_PTR(human),sizeof(g_kbm5_human));
 for(i=0;i<12;++i)g_kbm5_human[(0x338/4)+i]=i%4==3?0:0xffffffffUL;
 g_kbm5_human[(0x338/4)+(kbm5_items[index].category==0?1:kbm5_items[index].category==1?0:2)]=kbm5_items[index].id;
 *(DWORD*)KBM5_PTR(c+0xb0)=0;
 kbm5_copy(g_kbm5_frames,KBM5_PTR(kbm1_u32(control+0x160)),framecount*0x44);
 for(i=0;i<framecount;++i)*((BYTE*)g_kbm5_frames+i*0x44+0x11)=0; /* omit ability-name labels, not native indicators */
 *(DWORD*)KBM5_PTR(c+0x160)=(DWORD)(ULONG_PTR)g_kbm5_frames;
 *(DWORD*)KBM5_PTR(c+0x164)=(DWORD)(ULONG_PTR)g_kbm5_frames+framecount*0x44;
 *(DWORD*)KBM5_PTR(c+0x168)=*(DWORD*)KBM5_PTR(c+0x164);
 g_kbm5_current_icon=icon;g_kbm5_current_owned=owned;g_kbm5_count=0;g_kbm5_role=0;
 g_kbm5_thread=pGetCurrentThreadId();g_kbm5_capture=1;
 ((KBM5_RENDER)(ULONG_PTR)g_kbm5_private)(KBM5_PTR(c));g_kbm5_capture=0;
}
static int kbm5_vector(DWORD p,DWORD end,DWORD stride,DWORD max){return end>=p&&(end-p)%stride==0&&(end-p)/stride<=max&&(!end||end==p||guide72_range(p,end-p,0));}
static DWORD CDECL kbm5_dispatch(DWORD control){
 DWORD view,human,pawn=0,owner=0,gate,manager,now,i,j,slot,icons[KBM5_N],owned[KBM5_N],eq[KBM5_N],model,frame,sourceframes;
 float source[4],localbounds[4],viewport[4],w,h,gap,total,scale,x,y,pitch,active[4],labelcolor[4];WORD label[32];
 static const float unused[4]={1,1,1,1};
 if(!g_kbm5_installed||!guide72_range(control,0x190,0)||kbm1_u32(control)!=g_kbm1_base+0xb5f04c||!*(BYTE*)KBM5_PTR(control+0xc))return 0;
 slot=kbm1_u32(control+0xb0);if(slot>2)return 0;
 view=kbm1_u32(control+0x18);if(!guide72_range(view,0x48c,0)||!*(BYTE*)KBM5_PTR(view+0x50))return 0;
 human=kbm1_resolve(kbm1_u32(view+0x460),0x694);
 if(!slot)ga1_observe(human);
 gate=kbm2_game_gate(human,&pawn,&owner,0);
 /* The input gate deliberately blocks casts when the buy UI (scene+24) is
  * active or Human UI flags are set, returning 21 or 7. Rendering the native
  * three-slot HUD does NOT obey that input gate. Allow only those two display
  * cases, provided the live HUD, pawn, owner and reciprocal view are valid.
  * All other input failures keep their original native HUD fallback. */
 if(gate&&gate!=7&&gate!=21)return 0;
 if(!kbm1_is_human(human)||!*(BYTE*)KBM5_PTR(view+0x14)||
    kbm1_resolve(kbm1_u32(human+0x690),0x48c)!=view)return 0;
 if(gate){
  pawn=kbm1_resolve(kbm1_u32(human+0x11c),0xf98);
  owner=pawn?kbm1_resolve(kbm1_u32(pawn+0x1c),0xa8):0;
  if(!pawn||!owner)return 0;
 }
 now=pGetTickCount();manager=kbm1_u32(g_kbm1_base+0xe79680);
 if(!g_kbm4_device_valid||manager!=g_kbm4_device_manager||now-g_kbm4_device_tick>=250){g_kbm4_device_result=kbm2_device_gate(manager);g_kbm4_device_manager=manager;g_kbm4_device_tick=now;g_kbm4_device_valid=1;}
 if(g_kbm4_device_result)return 0;
 if(slot)return view==g_kbm5_hide_view&&now-g_kbm5_hide_tick<250;
 if(!kbm5_lock())return 0;g_kbm5_hide_view=0;++g_kbm5_seen;g_kbm5_gate=gate;
 if(!pawn||!owner||((KBM2_THIS0)(ULONG_PTR)(g_kbm1_base+0x37e2a0))(KBM5_PTR(human))){g_kbm5_gate=11;goto fail;}
 sourceframes=kbm1_u32(control+0x160);
 if(!sourceframes||!kbm5_vector(sourceframes,kbm1_u32(control+0x164),0x44,16)||sourceframes==kbm1_u32(control+0x164)||!guide72_range(kbm1_u32(g_kbm1_base+0x1542c18),0x28,0)){g_kbm5_gate=101;goto fail;}
 for(i=0;i<4;++i){viewport[i]=kbm4_float(view+0x46c+i*4);if(!kbm4_finite(viewport[i])){g_kbm5_gate=102;goto fail;}}
 if(viewport[2]<=0||viewport[3]<=0||viewport[2]>32768||viewport[3]>32768){g_kbm5_gate=102;goto fail;}
 if(g_kbm5_identity!=kbm1_u32(human+4)||g_kbm5_source_view!=view){mem_zero(g_kbm5_controls,sizeof(g_kbm5_controls));g_kbm5_identity=kbm1_u32(human+4);g_kbm5_source_view=view;}
 g_kbm5_owned=g_kbm5_equipped=g_kbm5_missing=g_kbm8_retail_ineligible=0;
 for(i=0;i<KBM5_N;++i){const KBM4_ITEM *it=&kbm5_items[i];
  icons[i]=((KBM4_GET)(ULONG_PTR)(g_kbm1_base+(it->category==0?0x3909c0:it->category==1?0x390980:0x390a00)))(KBM5_PTR(view),it->id);
  if(!guide72_range(icons[i],0x44,0)||!*(BYTE*)KBM5_PTR(icons[i]+0x40))g_kbm5_missing|=1UL<<i;
  owned[i]=eq[i]=0;
  if(it->category<2){model=((KBM4_GET)(ULONG_PTR)(g_kbm1_base+(it->category==0?0x3d5fb0:0x3d5e30)))(KBM5_PTR(pawn),it->id);owned[i]=guide72_range(model,0x30,0);}
  else owned[i]=(LONG)((KBM4_GET)(ULONG_PTR)(g_kbm1_base+0x540f80))(KBM5_PTR(pawn),it->id)>0;
  for(j=0;j<3;++j)if(kbm1_u32(human+0x338+j*16+(it->category==0?4:it->category==1?0:8))==it->id)eq[i]=1;
  /* KBM8: Direct-cast items must not show a slot-equipped accent.  Keep
   * evidence of any legacy three-slot assignment for follow-up native input
   * work, but do not mutate the equipment/essence slots from a draw hook. */
  if(eq[i]&&!kbm8_equippable(it)){g_kbm8_retail_ineligible|=1UL<<i;eq[i]=0;}
  if(owned[i])g_kbm5_owned|=1UL<<i;if(eq[i])g_kbm5_equipped|=1UL<<i;
 }
 if(g_kbm5_missing){g_kbm5_gate=103;goto fail;}
 kbm4_color(view,kbm1_u32(control+0xe0),active,unused);kbm4_color(view,kbm1_u32(control+0xdc),labelcolor,unused);
 mem_zero(g_kbm5_batch_count,sizeof(g_kbm5_batch_count));
 /* Capture the complete row before publishing it or hiding any original slot.
  * Union all native indicator bounds, including dots above/below the square. */
 for(i=0;i<KBM5_N;++i){
  kbm5_capture_cell(control,human,i,icons[i],owned[i]);
  if(!kbm5_measure(localbounds,&frame)||g_kbm5_overflow){
   g_kbm5_gate=104;kbm5_submit_all(1);
   for(j=0;j<i;++j){g_kbm5_count=g_kbm5_batch_count[j];kbm5_copy(g_kbm5_commands,g_kbm5_batch[j],g_kbm5_count*4);kbm5_submit_all(1);}
   goto fail;
  }
  if(!i)for(j=0;j<4;++j)source[j]=localbounds[j];
  else{for(j=0;j<2;++j)if(localbounds[j]<source[j])source[j]=localbounds[j];for(j=2;j<4;++j)if(localbounds[j]>source[j])source[j]=localbounds[j];}
  g_kbm5_batch_count[i]=g_kbm5_count;g_kbm5_batch_frame[i]=frame;
  kbm5_copy(g_kbm5_batch[i],g_kbm5_commands,g_kbm5_count*4);kbm5_copy(g_kbm10_batch_roles[i],g_kbm5_roles,g_kbm5_count*4);g_kbm5_count=0;
 }
 h=viewport[3]*(float)g_kbm4_size*(float)g_kbm6_compact*0.0001f;
 scale=h/(source[3]-source[1]);w=(source[2]-source[0])*scale;
 /* KBM30: one continuous bar. Preserve KBM29's tile height even where its
  * width cap was active: calculate the same scale using its old footprint,
  * then remove the two group spacers and center the smaller actual width. */
 pitch=w*(1.0f-(float)g_kbm7_overlap*0.01f);
 gap=w*(float)g_kbm7_group_gap*0.01f;
 total=w+pitch*(KBM5_N-1)+w*0.36f;
 if(total>viewport[2]*0.84f){float fit=viewport[2]*0.84f/total;scale*=fit;h*=fit;w*=fit;pitch*=fit;gap*=fit;total*=fit;}
 total=w+pitch*(KBM5_N-1)+gap*2.0f;
 x=viewport[0]+(viewport[2]-total)*0.5f;
 y=viewport[1]+(g_kbm7_flush_top?0.0f:viewport[3]*(float)g_kbm4_top*0.01f);
 for(i=0;i<4;++i)g_kbm5_source_bounds[i]=source[i];g_kbm5_cell[0]=w;g_kbm5_cell[1]=h;
 g_kbm7_layout[0]=x;g_kbm7_layout[1]=y;g_kbm7_layout[2]=pitch;g_kbm7_layout[3]=gap;g_kbm7_layout[4]=total;
 for(i=0;i<KBM5_N;++i){
  g_kbm5_count=g_kbm5_batch_count[i];frame=g_kbm5_batch_frame[i];
  kbm5_copy(g_kbm5_commands,g_kbm5_batch[i],g_kbm5_count*4);kbm5_copy(g_kbm5_roles,g_kbm10_batch_roles[i],g_kbm5_count*4);
  if(!i)k25_edges(view,source,x,y,total,scale);
  kbm5_draw_cell(view,frame,source,x,y,scale,owned[i],eq[i],active);
  if(g_kbm4_labels&&kbm1_u32(view+0x88)&&kbm1_u32(view+0x8c)>kbm1_u32(view+0x88)&&
     guide72_range(kbm1_u32(view+0x88),4,0)&&kbm5_items[i].key<13&&k25_primary(kbm5_items[i].key)!=K25_UNBOUND){
   k25_label(kbm5_items[i].key,label);
   k25_hud_label(view,x+w*0.5f,y+h*1.03f,label);
  }
  if(i+1<KBM5_N){x+=pitch;if(i==6||i==10)x+=gap;}
 }
 ++g_kbm5_success;g_kbm5_hide_view=view;g_kbm5_hide_tick=now;g_kbm5_pending=1;g_kbm5_busy=0;return 1;
fail:
 g_kbm5_pending=1;g_kbm5_busy=0;return 0;
}
__declspec(naked) static void kbm5_entry_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push dword ptr [ebx+24]
 call kbm5_dispatch
 add esp,4
 test eax,eax
 jz original
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 ret
original:
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 push ebp
 mov ebp,esp
 and esp,-8
 jmp dword ptr [g_kbm5_entry_cont]
}}
static void kbm5_flush(void){DWORD now;char line[480],*p;DWORD i;
 kbm10_flush_badges();kbm18_flush();
 if(!g_kbm5_pending||!pGetTickCount)return;now=pGetTickCount();if(now-g_kbm5_log_tick<3000)return;
 if(!kbm5_lock())return;g_kbm5_log_tick=now;g_kbm5_pending=0;
 p=m109_cat(line,"KBM10 NATIVE_HUD");p=fire1_num(p," gate=",g_kbm5_gate);p=fire1_num(p," frames=",g_kbm5_success);
 p=jump1_hexfield(p," owned=",g_kbm5_owned);p=jump1_hexfield(p," equipped=",g_kbm5_equipped);p=jump1_hexfield(p," missing=",g_kbm5_missing);p=jump1_hexfield(p," legacy_ineligible=",g_kbm8_retail_ineligible);p=fire1_num(p," overflow=",g_kbm5_overflow);
 p=m109_cat(p," native_bounds=");for(i=0;i<4;++i){if(i)p=m109_cat(p,",");p=m109_hex(p,kbm4_bits(g_kbm5_source_bounds[i]));}
 p=m109_cat(p," cell=");p=m109_hex(p,kbm4_bits(g_kbm5_cell[0]));p=m109_cat(p,",");p=m109_hex(p,kbm4_bits(g_kbm5_cell[1]));
 p=m109_cat(p," layout=");for(i=0;i<5;++i){if(i)p=m109_cat(p,",");p=m109_hex(p,kbm4_bits(g_kbm7_layout[i]));}
 *p=0;g_kbm5_busy=0;m109_atomic_line(line);
}
static void kbm5_call_patch(BYTE *code,DWORD va,void *fn){DWORD off=va-0x913d60;code[off]=0xe8;*(DWORD*)(code+off+1)=(DWORD)(ULONG_PTR)fn-((DWORD)(ULONG_PTR)code+off+5);}
static void kbm5_install(void){
 DWORD base=g_kbm1_base,i,j,old,tmp,mem,target;BYTE *code,entry[6],queue[7];HMODULE kernel;KBM5_ALLOC alloc;
 static const BYTE entrysig[6]={0x55,0x8b,0xec,0x83,0xe4,0xf8},queuesig[7]={0x56,0x57,0x8b,0xf1,0x8d,0x7e,0x58};
 if(g_kbm5_attempted||!g_kbm2_installed)return;g_kbm5_attempted=1;

 g_kbm4_top=3;g_kbm4_size=6;g_kbm4_labels=1;
 g_kbm6_compact=83;
 g_kbm7_flush_top=1;
 g_kbm7_overlap=5;
 g_kbm7_group_gap=0;
 g_kbm10_trace_enabled=kbm2_read_config("BadgeTrace",0)!=0;
 if(g_kbm7_flush_top>1||g_kbm7_overlap>15||g_kbm7_group_gap>60||g_kbm8_outline_expand>12)goto disabled;
 if(g_kbm4_top>25||g_kbm4_size<3||g_kbm4_size>10||g_kbm6_compact<60||g_kbm6_compact>100||!pGetCurrentThreadId||!pVirtualProtect||!g_guide72_flush)goto disabled;
 if(!guide72_range(base+KBM5_NATIVE_RVA,KBM5_NATIVE_SIZE,0)||!guide72_signature(base+0x2fb520,queuesig,7))goto disabled;
 /* Verify every byte of the original function, accounting only for PE rebasing. */
 for(i=0;i<KBM5_NATIVE_SIZE;++i){BYTE expected=kbm5_native_bytes[i];
  for(j=0;j<sizeof(kbm5_absfix)/4;++j)if(i>=kbm5_absfix[j]&&i<kbm5_absfix[j]+4){DWORD value=*(const DWORD*)(kbm5_native_bytes+kbm5_absfix[j])+base-0x400000;expected=(BYTE)(value>>((i-kbm5_absfix[j])*8));break;}
  if(*(BYTE*)KBM5_PTR(base+KBM5_NATIVE_RVA+i)!=expected)goto disabled;
 }
 kernel=find_module("kernel32.dll");alloc=kernel?(KBM5_ALLOC)pe_getproc(kernel,"VirtualAlloc"):0;if(!alloc)goto disabled;
 mem=(DWORD)(ULONG_PTR)alloc(0,0x2000,0x3000,4);if(!mem)goto disabled;code=(BYTE*)KBM5_PTR(mem);
 kbm5_copy(code,kbm5_native_bytes,KBM5_NATIVE_SIZE);
 for(i=0;i<sizeof(kbm5_absfix)/4;++i){DWORD off=kbm5_absfix[i],value=*(DWORD*)(code+off);*(DWORD*)(code+off)=value>=0x913d60&&value<0x91496c?mem+(value-0x913d60):value+base-0x400000;}
 for(i=0;i<sizeof(kbm5_relfix)/sizeof(kbm5_relfix[0]);++i)*(DWORD*)(code+kbm5_relfix[i].offset)=base+kbm5_relfix[i].target-(mem+kbm5_relfix[i].offset+4);
 code[0x913dc0-0x913d60]=0xb8;*(DWORD*)(code+(0x913dc1-0x913d60))=(DWORD)(ULONG_PTR)g_kbm5_human;
 kbm5_call_patch(code,0x914494,kbm5_icon);kbm5_call_patch(code,0x914590,kbm5_dots);
 kbm5_call_patch(code,0x914640,kbm5_tintdots);kbm5_call_patch(code,0x9146f0,kbm5_tintdots);kbm5_call_patch(code,0x9147a0,kbm5_tintdots);kbm5_call_patch(code,0x91434f,kbm5_charge);
 i=0x914253-0x913d60;code[i]=0xe9;*(DWORD*)(code+i+1)=(DWORD)(ULONG_PTR)kbm5_state_wrap-(mem+i+5);code[i+5]=0x90;g_kbm5_state_cont=mem+i+6;
 kbm5_copy(code+0x1000,queuesig,7);code[0x1007]=0xe9;*(DWORD*)(code+0x1008)=base+0x2fb527-(mem+0x100c);
 if(!pVirtualProtect(code,0x2000,0x20,&old))goto disabled;g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffffUL,code,0x2000);
 g_kbm5_private=mem;g_kbm5_submit=mem+0x1000;g_kbm5_entry_cont=base+0x513d66;g_kbm5_queue_cont=base+0x2fb527;
 queue[0]=0xe9;*(DWORD*)(queue+1)=(DWORD)(ULONG_PTR)kbm5_queue_wrap-(base+0x2fb525);queue[5]=queue[6]=0x90;
 entry[0]=0xe9;*(DWORD*)(entry+1)=(DWORD)(ULONG_PTR)kbm5_entry_wrap-(base+0x513d65);entry[5]=0x90;
 if(!guide72_patch(base+0x2fb520,queue,7))goto disabled;
 if(!guide72_patch(base+0x513d60,entry,6)){guide72_patch(base+0x2fb520,queuesig,7);goto disabled;}
 g_kbm5_installed=1;kbm18_install();k25_hud_install();cash1_install();m109_atomic_line("KBM10 INSTALLED native alpha-silhouette equipped outline; tech key mapping corrected; bounded legacy badge discovery; controller unchanged");return;
disabled:
 m109_atomic_line("KBM5 DISABLED unsupported native renderer/config; original HUD and KBM3 retained");
}
