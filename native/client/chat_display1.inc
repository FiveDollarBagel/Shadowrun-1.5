/* CLN1: canvas-only chat surface; the obsolete display-test label is removed.
 * Input/focus handling lives in chat_local1.inc; message rendering is separate.
 * Draws after the existing title UI call, on that exact rendering thread.
 */
#include "chat_display_signatures.inc"
typedef int (STDCALL *CD_CREATE)(const WORD*,DWORD*);
typedef int (STDCALL *CD_ONE)(DWORD);
typedef int (STDCALL *CD_TWO)(DWORD,DWORD);
typedef int (STDCALL *CD_PROP_ID)(DWORD,const WORD*,DWORD*);
typedef int (STDCALL *CD_PROP)(DWORD,DWORD,DWORD,const void*);
typedef void (STDCALL *CD_NUMBER)(void*,DWORD);
typedef int (STDCALL *CD_TEXT)(DWORD,const WORD*);
typedef int (STDCALL *CD_VALUE)(void*);
typedef int (STDCALL *CD_MATRIX)(DWORD,float*);
typedef void (__thiscall *CD_FRAME)(DWORD);
static DWORD g_cd_installed,g_cd_root,g_cd_context,g_cd_manager;
static DWORD g_cd_original,g_cd_logs,g_cd_failed_context,g_cd_busy;
static DWORD g_cd_draw_logged;
static DWORD cd_u32(DWORD p,DWORD offset){return host_read(p,offset);}
static int cd_valid(DWORD h){
 return h&&((CD_ONE)(ULONG_PTR)(g_fov_base+0x775ba6))(h)!=0;
}
static int cd_property(DWORD h,const WORD *name,DWORD setter,DWORD number){
 DWORD id=0,value[4];int r;
 ((CD_VALUE)(ULONG_PTR)(g_fov_base+0x785c4f))(value);
 r=((CD_PROP_ID)(ULONG_PTR)(g_fov_base+0x775693))(h,name,&id);
 if(r>=0){
  /* These native numeric setters do not return an HRESULT. Float arguments
   * are passed as their exact 32-bit stack representation. */
  ((CD_NUMBER)(ULONG_PTR)(g_fov_base+setter))(value,number);
  r=((CD_PROP)(ULONG_PTR)(g_fov_base+0x777cf1))(h,id,0,value);
 }
 ((CD_VALUE)(ULONG_PTR)(g_fov_base+0x786215))(value);return r>=0;
}
static void cd_destroy(void){
 cl_surface_destroy();cv_destroy();
 if(cd_valid(g_cd_root))((CD_ONE)(ULONG_PTR)(g_fov_base+0x77bd38))(g_cd_root);
 g_cd_root=g_cd_context=g_cd_manager=0;
}
static int cd_create(DWORD manager,DWORD context){
 const char *stage="canvas";
 if(((CD_CREATE)(ULONG_PTR)(g_fov_base+0x77bcff))(L"XuiCanvas",&g_cd_root)<0||!g_cd_root)goto failed;
 stage="canvas layout";
 if(!mi_place(g_cd_root,0,0,1175,660))goto failed;
 /* The native editor attaches to this canvas; chat glyphs use cv_draw.
  * No heading or display-test text object is needed in either path. */
 g_cd_manager=manager;g_cd_context=context;g_cd_draw_logged=0;
 if(g_cd_logs++<8)m109_atomic_line("CLN1 chat canvas created; display-test label removed");
 return 1;
failed:
 cd_destroy();g_cd_failed_context=context;
 if(g_cd_logs++<8){char line[128],*p=line;p=m109_cat(p,"CD4 surface creation failed at ");p=m109_cat(p,stage);*p=0;m109_atomic_line(line);}
 return 0;
}
static int cd_context(DWORD *manager,DWORD *context){
 DWORD m,c;
 m=cd_u32(g_fov_base,0xdb63d8);
 if(!guide72_range(m,0xb8,0))return 0;
 c=cd_u32(m,0xc);
 if(!guide72_range(c,0xdc,0)||!cd_u32(c,0)||!cd_u32(c,0xd8)||cd_u32(c,0xc4))return 0;
 /* +D8 means external-device rendering. With zero, native Begin would Clear
  * and native Present would present independently: never enter that path. */
 *manager=m;*context=c;return 1;
}
static int cd_scope(int allow_matchinfo){
 DWORD input,ui,manager,scene;int connected;
 if(!g_kbm2_installed||!g_kbm2_foreground)return 0;
 input=cd_u32(g_fov_base,0xe79680);
 if(!guide72_range(input,0x94,0)||cd_u32(input,0)!=g_fov_base+0xb39fc4)return 0;
 if((DWORD)(ULONG_PTR)g_kbm2_foreground()!=cd_u32(input,0x50))return 0;
 ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231550))();
 connected=guide72_range(g_fov_base+0x153e520,0x6c,0)&&cd_u32(g_fov_base+0x153e520,0x68)==7;
 ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231560))();
 if(!connected)return 0;
 ui=cd_u32(g_fov_base,0xe77b7c);manager=cd_u32(g_fov_base,0xdb63d8);
 if(!guide72_range(ui,0x653,0)||!guide72_range(manager,0x70,0))return 0;
 if(cd_u32(manager,0x64)){
  if(allow_matchinfo&&g_mi_installed&&g_mi_owner&&g_mi_chat&&cd_u32(manager,0x64)==g_mi_owner)return 4;
  return 0;
 }
 /* Native gameplay gate. Permit the known lobby too; exclude settings,
  * purchase screens and MATCH INFO so the preview cannot cover their text. */
 if(*(BYTE*)(ULONG_PTR)(ui+0x650)){
  scene=cd_u32(manager,0x68);
  if(!guide72_range(scene,0x25,0))return 0;
  if(scene==g_host_lobby)return 2;
  if(*(BYTE*)(ULONG_PTR)(scene+0x24))return 0;
 }
 return 1;
}
static int cd_should_draw(void){return cd_scope(0);}
/* CJ1: Enter composes with either native control mode. This gate verifies
 * the input manager, not the selected keyboard/controller preference. */
static int cd_keyboard_scope(void){
 DWORD input=cd_u32(g_fov_base,0xe79680);
 return guide72_range(input,0x94,0)&&cd_u32(input,0)==g_fov_base+0xb39fc4;
}
static int cd_editor_scope(void){
 if(g_cl_mi_owner&&(g_cl_state==1||g_cl_state==2)&&g_cl_mi_owner==g_mi_owner&&cd_scope(1)==4)return 4;
 return cd_should_draw();
}
static void CDECL cd_draw(void){
 DWORD manager=0,context=0,i,payload[4],message[5];float saved[16],matrix[16],width,height;
 int began=0,matrix_saved=0,r=0,submitted=0,scope;
 if(!g_cd_installed||g_cd_busy)return;
 g_cd_busy=1;mp1_frame();cl_pump(0);ui15_frame();
 scope=cd_editor_scope();if(!scope)goto done;
 if(!cd_context(&manager,&context))goto done;
 if(g_cd_root&&(g_cd_context!=context||g_cd_manager!=manager||!cd_valid(g_cd_root)))cd_destroy();
 if(!g_cd_root){if(context==g_cd_failed_context||!cd_create(manager,context))goto done;}
 cl_pump(1);
 if(scope==4&&(!g_cl_mi_owner||g_cl_state!=2))goto done;
 width=*(float*)(ULONG_PTR)(manager+0x48);height=*(float*)(ULONG_PTR)(manager+0x4c);
 if(!(width>=320&&width<=16384&&height>=200&&height<=16384))goto done;
 if(((CD_TWO)(ULONG_PTR)(g_fov_base+0x7a67a3))(context,0xff000000UL)<0){
  /* Native Begin can fail after incrementing its nesting counter. */
  if(cd_u32(context,0xc4)==1)((CD_ONE)(ULONG_PTR)(g_fov_base+0x7a4720))(context);
  goto done;
 }
 began=1;
 if(((CD_MATRIX)(ULONG_PTR)(g_fov_base+0x7a4851))(context,saved)<0)goto finish;
 matrix_saved=1;for(i=0;i<16;i++)matrix[i]=0;
 matrix[0]=width/1175.0f;matrix[5]=height/660.0f;matrix[10]=matrix[15]=1;
 if(((CD_MATRIX)(ULONG_PTR)(g_fov_base+0x7a5efb))(context,matrix)<0)goto finish;
 /* Keep the existing native editor's XM_RENDER lifecycle. CI9 presents the
  * HUD-font glyphs after this private XUI batch without adding a D3D hook. */
 payload[0]=context;payload[1]=0xffffffffUL;payload[2]=1;payload[3]=0;
 message[0]=20;message[1]=0;message[2]=0;message[3]=16;message[4]=(DWORD)(ULONG_PTR)payload;
 r=((CD_TWO)(ULONG_PTR)(g_fov_base+0x77adf4))(g_cd_root,(DWORD)(ULONG_PTR)message);
 submitted=(r>=0);
finish:
 if(matrix_saved)((CD_MATRIX)(ULONG_PTR)(g_fov_base+0x7a5efb))(context,saved);
 if(began)((CD_ONE)(ULONG_PTR)(g_fov_base+0x7a4720))(context);
 if(submitted)cv_draw(context,width,height);
 if(r<0&&g_cd_logs++<8)m109_atomic_line("CD4 native surface draw failed; input unchanged");
 if(submitted&&g_cv_ready&&!(g_cd_draw_logged&(DWORD)scope)){
  if(g_cd_logs++<8){
   char line[192],*p=line;
   p=m109_cat(p,scope==2?"CI9 LOBBY shared native-font renderer ready":"CI9 GAMEPLAY shared native-font renderer ready");
   p=m109_cat(p," viewport=");p=m109_hex(p,(DWORD)width);*p++='x';p=m109_hex(p,(DWORD)height);
   p=m109_cat(p,"; visual confirmation required");*p=0;m109_atomic_line(line);
  }
  g_cd_draw_logged|=(DWORD)scope;
 }
done:g_cd_busy=0;
}
/* Preserve original return registers/flags and x87/SSE as well as the ABI.
 * The native call runs once with its original ECX; the second half is scoped
 * to this native render phase. Three sites call it directly; 7CDE38 calls
 * the 70C730 tail-jump thunk. Preflight verifies that exact thunk too. */
__declspec(naked) static void cd_frame(void){__asm{
 call dword ptr [g_cd_original]
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 call cd_draw
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 ret
}}
static int cd_helpers(DWORD base){
 DWORD i,j;BYTE expected[32],send[5];
 /* GUIDE72 owns the original message entry. Validate that exact existing
  * detour as well as the untouched native body; never overwrite it. */
 if(!g_guide72_installed)return 0;
 send[0]=0xe9;*(DWORD*)(send+1)=(DWORD)(ULONG_PTR)guide72_send_wrap-(base+GUIDE72_SEND_RVA+5);
 if(!guide72_signature(base+GUIDE72_SEND_RVA,send,5))return 0;
 for(i=0;i<sizeof(cd_signatures)/sizeof(cd_signatures[0]);i++){
  for(j=0;j<cd_signatures[i].size;j++)expected[j]=cd_signatures[i].bytes[j];
  for(j=0;j+4<=cd_signatures[i].size;j++)if(cd_signatures[i].relocations&(1UL<<j))*(DWORD*)(expected+j)+=base-0x400000UL;
  if(!guide72_signature(base+cd_signatures[i].rva,expected,cd_signatures[i].size))return 0;
 }
 return 1;
}
static void cd_install(void){
 static const struct {DWORD site,target;} sites[]={
  {0x870d,0x3127b0},{0x30f661,0x3127b0},{0x30f6c0,0x3127b0},
  {0x3cde38,0x30c730}
 };
 BYTE old[4][5],patch[5];DWORD i,j,base=g_fov_base;
 if(g_cd_installed||!g_mi_installed||!g_kbm2_installed)return;
 if(!cd_helpers(base))goto mismatch;
 for(i=0;i<4;i++){
  old[i][0]=0xe8;*(DWORD*)(old[i]+1)=(base+sites[i].target)-(base+sites[i].site+5);
  if(!guide72_signature(base+sites[i].site,old[i],5))goto mismatch;
 }
 g_cd_original=base+0x3127b0;
 for(i=0;i<4;i++){
  patch[0]=0xe8;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)cd_frame-(base+sites[i].site+5);
  if(!guide72_patch(base+sites[i].site,patch,5)){
   for(j=0;j<i;j++)if(!guide72_patch(base+sites[j].site,old[j],5))m109_atomic_line("CD4 rollback failed");
   m109_atomic_line("CD4 installation failed; chat surface disabled");return;
  }
 }
 g_cd_installed=1;m109_atomic_line("CLN1 INSTALLED: native chat canvas and render-thunk route; no display-test label");return;
mismatch:m109_atomic_line("CD4 executable signature mismatch; chat surface disabled");
}
