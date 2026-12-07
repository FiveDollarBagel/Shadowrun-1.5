/* HOST5 / 199.22.5. Retail-lobby bisection: preserve the confirmed HOST3
 * pre-create UI/ABI fixes, but do not replace or hook the private-match lobby.
 * HOST4 reproduced the exact HOST2/HOST3 XUR reader crash even with corrected
 * count metadata, so the generated lobby scene is isolated completely here. */
#include "host_assets.inc"
#define HOST_DIR_PASSWORD 0x40000000UL
#define HOST_PASS_MAX 32
static DWORD g_host_installed,g_host_ready[4],g_host_owner,g_host_lobby;
static DWORD g_host_access,g_host_show,g_host_create,g_host_masked,g_host_plain,g_host_label,g_host_help,g_host_lobby_button;
static DWORD g_host_open_edit,g_host_edit,g_host_draft_protected,g_host_show_password,g_host_protected;
static unsigned short g_host_password[HOST_PASS_MAX+1];
static int host_apply(int locked,const unsigned short *password);
static int host_is_owner(void);
static void host_client_cancel(void);
static int host_gateway_press(DWORD owner,DWORD sender,DWORD extra,DWORD handled);
static void host_gateway_tick(DWORD owner);
typedef int (__thiscall *HOST_EVENT2)(DWORD,DWORD,DWORD);
typedef int (__thiscall *HOST_EVENT3)(DWORD,DWORD,DWORD,DWORD);
typedef int (__thiscall *HOST_EVENT0)(DWORD);
typedef int (__thiscall *HOST_REG)(DWORD,DWORD,DWORD,DWORD);
typedef const unsigned short *(CDECL *HOST_EDIT_GET)(DWORD);
typedef int (STDCALL *HOST_TEXT_SET)(DWORD,const unsigned short*);
static DWORD host_read(DWORD p,DWORD o){return *(DWORD*)(ULONG_PTR)(p+o);}
static DWORD host_bind(DWORD owner,const unsigned short *id){DWORD h=0;((MENU_BIND_FN)(ULONG_PTR)(g_fov_base+0x27b20))(owner,id,&h);return h==0xffffffffUL?0:h;}
static void host_text(DWORD h,const unsigned short*s){if(h)((HOST_TEXT_SET)(ULONG_PTR)(g_fov_base+0x781a47))(h,s);}
static void host_visible(DWORD h,int show){if(h){((GUIDE72_SET_FN)(ULONG_PTR)(g_fov_base+GUIDE72_SHOW_RVA))(h,show);((GUIDE72_SET_FN)(ULONG_PTR)(g_fov_base+GUIDE72_ENABLE_RVA))(h,show);}}
/* Keep the unusual retail EAX+stack ABI inside an out-of-line C ABI thunk.
   A normal C call tells the compiler that EAX/ECX/EDX are volatile. Inlining
   the former MS asm block hid the native call's ECX/EDX clobbers. */
__declspec(naked) static void CDECL host_edit_set_native(DWORD h,const unsigned short *s){__asm{
 mov eax,dword ptr [esp+8]
 mov edx,dword ptr [g_fov_base]
 add edx,05b6e0h
 push dword ptr [esp+4]
 call edx
 add esp,4
 ret
 }}
static void host_edit_text(DWORD h,const unsigned short *s){if(h)host_edit_set_native(h,s);}
static const unsigned short *host_edit_read(DWORD h){const unsigned short*s=h?((HOST_EDIT_GET)(ULONG_PTR)(g_fov_base+0x5b6a0))(h):0;return s?s:L"";}
static int host_password_copy(unsigned short *d,const unsigned short*s){DWORD i;for(i=0;i<HOST_PASS_MAX&&s[i];++i)d[i]=s[i];d[i]=0;return !s[i];}
static void host_controls(void){
 host_text(g_host_access,g_host_draft_protected?L"MATCH ACCESS: PASSWORD PROTECTED":L"MATCH ACCESS: OPEN");
 host_visible(g_host_label,g_host_draft_protected);host_visible(g_host_show,g_host_draft_protected);
 host_visible(g_host_masked,g_host_draft_protected&&!g_host_show_password);host_visible(g_host_plain,g_host_draft_protected&&g_host_show_password);
 host_text(g_host_show,g_host_show_password?L"HIDE PASSWORD":L"SHOW PASSWORD");
 host_text(g_host_create,g_host_edit?L"APPLY":L"CREATE MATCH");
 host_text(g_host_help,g_host_edit?L"Changes apply to new joins. Players already connected stay in the match.":L"Your match appears in Server Browser. Choose who can join before creating it.");
}
static void host_prepare(DWORD owner){
 g_host_owner=owner;g_host_edit=g_host_open_edit&&host_is_owner();g_host_open_edit=0;g_host_draft_protected=g_host_protected;g_host_show_password=0;
 g_host_access=host_bind(owner,L"btn_Access");g_host_show=host_bind(owner,L"btn_Show");g_host_create=host_bind(owner,L"btn_CreateMatch");
 g_host_masked=host_bind(owner,L"PasswordMasked");g_host_plain=host_bind(owner,L"PasswordVisible");g_host_label=host_bind(owner,L"PasswordLabel");g_host_help=host_bind(owner,L"HostHelp");
 host_edit_text(g_host_masked,g_host_password);host_edit_text(g_host_plain,g_host_password);host_controls();
 if(g_host_access){*(DWORD*)(ULONG_PTR)(owner+0x48)=g_host_access;*(DWORD*)(ULONG_PTR)(owner+0x4c)=g_host_access;}
 m109_atomic_line("HOST1 Host Options opened");
}
static int __thiscall host_init(DWORD o,DWORD a,DWORD b){int r;
 if(!g_host_ready[1])return ((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x2ee50))(o,a,b);
 /* HOST7: let the retail PrivateMatch_Xbox initializer run first. HOST1 had
    replaced this lifecycle with a minimal generic init, which is the strongest
    remaining difference before the post-create native type-0 serializer crash.
    The custom controls are prepared only after retail has initialized its
    per-scene/session state. */
 r=((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x2ee50))(o,a,b);
 host_prepare(o);
 return r;
}
static int __thiscall host_press(DWORD o,DWORD sender,DWORD extra,DWORD handled){unsigned short pass[HOST_PASS_MAX+1];int ok;
 if(!g_host_ready[1]||o!=g_host_owner)return ((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x2f7c0))(o,sender,extra,handled);
 if(sender==g_host_access){g_host_draft_protected=!g_host_draft_protected;host_controls();}
 else if(sender==g_host_show){
  host_password_copy(pass,host_edit_read(g_host_show_password?g_host_plain:g_host_masked));g_host_show_password=!g_host_show_password;
  host_edit_text(g_host_show_password?g_host_plain:g_host_masked,pass);host_controls();
  for(DWORD i=0;i<=HOST_PASS_MAX;i++)pass[i]=0;
 }else if(sender==g_host_create){
  if(g_host_edit&&!host_is_owner()){host_text(g_host_help,L"Only the host can change these options.");goto consumed;}
  ok=host_password_copy(pass,host_edit_read(g_host_show_password?g_host_plain:g_host_masked));
  if(g_host_draft_protected&&(!ok||!pass[0])){host_text(g_host_help,L"Enter a password (1-32 characters), or choose Open.");goto clear_pass;}
  ok=host_apply(g_host_draft_protected,pass);
  if(ok<0){host_text(g_host_help,L"A connected player needs the HOST1 update. Keep Open until they leave.");goto clear_pass;}
  if(!ok){host_text(g_host_help,L"Could not apply Host Options. Please try again.");goto clear_pass;}
  if(g_host_edit){
   ((MENU_SOUND_FN)(ULONG_PTR)(g_fov_base+0x277d0))();
   ((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x285b0))(o,host_read(o,0xc),extra,handled);
  }else{
   /* HOST7: HOST6 proved the retail handler ignores our replacement button
      handle. With the retail scene initializer restored above, use the same
      downstream CreateMatch action as HOST1-HOST5 and test whether the missing
      retail lifecycle state was the actual cause of +0x25D49E. */
   ((MENU_SOUND_FN)(ULONG_PTR)(g_fov_base+0x312b60))();
  }
clear_pass: for(DWORD i=0;i<=HOST_PASS_MAX;i++)pass[i]=0;
 }else if(sender==host_read(o,0xc)){
  if(g_host_edit)return ((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x285b0))(o,sender,extra,handled);
  /* Original pre-create Back cancels native session setup and returns to Multiplayer. */
  return ((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x2f7c0))(o,sender,extra,handled);
 }else return ((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x285b0))(o,sender,extra,handled);
consumed: if(handled)*(DWORD*)(ULONG_PTR)handled=1;return 0;
}
static int __thiscall host_focus(DWORD o,DWORD a,DWORD b,DWORD c){return g_host_ready[1]?0:((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x2e8c0))(o,a,b,c);}
static int __thiscall host_nav(DWORD o,DWORD a,DWORD b){return g_host_ready[1]?0:((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x2e950))(o,a,b);}
static int __thiscall host_notify(DWORD o,DWORD a,DWORD b,DWORD c){return g_host_ready[1]?0:((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x2f620))(o,a,b,c);}
static int __thiscall host_frame(DWORD o,DWORD a,DWORD b){return ((HOST_EVENT2)(ULONG_PTR)(g_fov_base+(g_host_ready[1]?0x28470:0x2f800)))(o,a,b);}
static int __thiscall host_show(DWORD o){if(g_host_ready[1])return 0;return ((HOST_EVENT0)(ULONG_PTR)(g_fov_base+0x2eaf0))(o);}
static int __thiscall host_lobby_init(DWORD o,DWORD a,DWORD b){int r=((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x2cc10))(o,a,b);
 if(g_host_ready[2]){g_host_lobby=o;g_host_lobby_button=host_bind(o,L"btn_HostOptions");host_visible(g_host_lobby_button,host_is_owner());}return r;}
static int __thiscall host_lobby_frame(DWORD o,DWORD a,DWORD b){int r=((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x2c040))(o,a,b);if(o==g_host_lobby)host_visible(g_host_lobby_button,host_is_owner());return r;}
static int __thiscall host_lobby_press(DWORD o,DWORD s,DWORD e,DWORD h){
 if(o==g_host_lobby&&g_host_lobby_button&&s==g_host_lobby_button){
  if(h)*(DWORD*)(ULONG_PTR)h=1;
  if(host_is_owner()) {g_host_open_edit=1;((MENU_SOUND_FN)(ULONG_PTR)(g_fov_base+0x277d0))();((MENU_OPEN_FN)(ULONG_PTR)(g_fov_base+0x20e50))(host_read(o,0x2c),host_read(o,0x30),1);}
  return 0;
 }return ((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x2cd00))(o,s,e,h);
}
static int __thiscall host_gate_press(DWORD o,DWORD s,DWORD e,DWORD h){
 if(g_host_ready[3]&&host_gateway_press(o,s,e,h))return 0;
 return ((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x5bee0))(o,s,e,h);
}
static int __thiscall host_gate_frame(DWORD o,DWORD a,DWORD b){int r=((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x28470))(o,a,b);if(g_host_ready[3])host_gateway_tick(o);return r;}
static __declspec(noinline) int host_patch_asset(DWORD addr,DWORD size){DWORD i,j,h=2166136261UL,old=0,tmp=0,changed=0;BYTE*b=(BYTE*)(ULONG_PTR)addr;MEMORY_BASIC_INFORMATION_LITE m;
 if(!g_host_installed)return 0;
 for(i=0;i<sizeof(host_assets)/sizeof(host_assets[0]);i++)if(host_assets[i].size==size)break;
 if(i==sizeof(host_assets)/sizeof(host_assets[0])||!guide72_range(addr,size,0))return 0;
 for(j=0;j<size;j++)h=(h^b[j])*16777619UL;
 for(i=0;i<sizeof(host_assets)/sizeof(host_assets[0]);i++)if(host_assets[i].size==size&&(host_assets[i].original==h||host_assets[i].patched==h))break;
 if(i==sizeof(host_assets)/sizeof(host_assets[0]))return 0;
 /* HOST5 diagnostic bisection: kind 2 is privatematch_lobby. Let the exact
    retail bytes pass through untouched instead of substituting our generated
    lobby scene. This deliberately leaves g_host_ready[2] false. */
 if(host_assets[i].kind==2)return 0;
 if(h!=host_assets[i].patched){
  if(!pVirtualQuery(b,&m,sizeof(m)))return 0;
  if(m.Type==0x40000UL||!guide72_range(addr,size,1)){if(!pVirtualProtect(b,size,m.Type==0x20000UL?4:8,&old))return 0;changed=1;}
  for(j=0;j<size;j++)b[j]=host_assets[i].data[j];if(changed)pVirtualProtect(b,size,old,&tmp);
 }
 g_host_ready[host_assets[i].kind]=1;m109_atomic_line("HOST1 native layout applied");return 1;
}
static struct {DWORD rva,original;void*target;} host_vpatches[]={
 {0xb0d4ec,0x2ee50,(void*)host_init},{0xb0d4f0,0x2f7c0,(void*)host_press},
 {0xb0d4f4,0x2e8c0,(void*)host_focus},{0xb0d500,0x2f800,(void*)host_frame},
 {0xb0d508,0x2e950,(void*)host_nav},{0xb0d50c,0x2f620,(void*)host_notify},{0xb0d52c,0x2eaf0,(void*)host_show},
 /* HOST6 retains HOST5 bisection: leave all retail lobby vtable entries untouched. */
 {0xb0d188,0x5bee0,(void*)host_gate_press},{0xb0d198,0x28470,(void*)host_gate_frame}
};
static __declspec(noinline) void host_install(void){DWORD i,value,count=sizeof(host_vpatches)/sizeof(host_vpatches[0]);
 if(g_host_installed||!g_menu_installed)return;
 for(i=0;i<count;i++)if(host_read(g_fov_base,host_vpatches[i].rva)!=g_fov_base+host_vpatches[i].original){m109_atomic_line("HOST1 signature mismatch; feature not installed");return;}
 for(i=0;i<count;i++){value=(DWORD)(ULONG_PTR)host_vpatches[i].target;if(!guide72_patch(g_fov_base+host_vpatches[i].rva,(BYTE*)&value,4)){
  while(i){i--;value=g_fov_base+host_vpatches[i].original;guide72_patch(g_fov_base+host_vpatches[i].rva,(BYTE*)&value,4);}m109_atomic_line("HOST1 install rolled back");return;
 }}g_host_installed=1;m109_atomic_line("HOST17 199.22.17 dedicated heartbeat lease-only; HOST16 worker + HOST15/HOST14/HOST13/HOST10 baseline preserved");
}
