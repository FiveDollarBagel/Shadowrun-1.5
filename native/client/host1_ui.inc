static void mp1_lobby(DWORD,int);
static void rules_lobby_heading(DWORD,int);
/* HOST39: HOST37 delete repair + native XUI caret-to-end correction.
   Normal printable typing remains completely native. After our own password text
   replacement/focus handoff, HOST39 asks XUI to place the caret at the end. */
#include "host_assets.inc"
#include "host_rules_assets.inc"
#define HOST_DIR_PASSWORD 0x40000000UL
#define HOST_PASS_MAX 32
static DWORD g_host_installed,g_host_ready[4],g_host_owner,g_host_lobby,g_host_lobby_hooks;
static DWORD g_host_lobby_slot_init,g_host_lobby_slot_press,g_host_lobby_slot_frame,g_host33_dispatch_original;
static DWORD g_host_lobby_pending;
static DWORD g_host_access,g_host_show,g_host_create,g_host_masked,g_host_plain,g_host_label,g_host_help,g_host_lobby_button;
static DWORD g_host_lobby_select,g_host_lobby_back;
static DWORD g_host51_access_mark;
static DWORD g_host_open_edit,g_host_edit,g_host_draft_protected,g_host_show_password,g_host_protected;
static unsigned short g_host_password[HOST_PASS_MAX+1];
static int host_apply(int locked,const unsigned short *password,int edit,DWORD epoch,DWORD bits);
static int host_is_owner(void);
static void host_client_cancel(void);
static int host_gateway_press(DWORD owner,DWORD sender,DWORD extra,DWORD handled);
static void host_gateway_tick(DWORD owner);
typedef int (__thiscall *HOST_EVENT2)(DWORD,DWORD,DWORD);
typedef int (__thiscall *HOST_EVENT3)(DWORD,DWORD,DWORD,DWORD);
typedef int (__thiscall *HOST_EVENT0)(DWORD);
typedef int (__thiscall *HOST_EVENT1)(DWORD,DWORD);
typedef int (__thiscall *HOST_REG)(DWORD,DWORD,DWORD,DWORD);
typedef const unsigned short *(CDECL *HOST_EDIT_GET)(DWORD);
typedef int (STDCALL *HOST_TEXT_SET)(DWORD,const unsigned short*);
static void host21_lobby_log(const char *tag,DWORD a,DWORD b,DWORD c,DWORD d);
static DWORD g_host24_option_press_logs;
static DWORD g_host32_edit_owner,g_host32_creating,g_host32_navigating;
static int host32_close_edit(void);
typedef int (STDCALL *HOST32_PARENT)(DWORD,DWORD*);
typedef int (__thiscall *HOST32_FACTORY)(DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD);
typedef int (__thiscall *HOST32_DESTROY)(DWORD,DWORD);
static DWORD host_parent(DWORD root){DWORD parent=0;if(root)((HOST32_PARENT)(ULONG_PTR)(g_fov_base+0x781065))(root,&parent);return parent;}
static DWORD host_read(DWORD p,DWORD o){return *(DWORD*)(ULONG_PTR)(p+o);}
static DWORD host_bind(DWORD owner,const unsigned short *id){DWORD h=0;((MENU_BIND_FN)(ULONG_PTR)(g_fov_base+0x27b20))(owner,id,&h);return h==0xffffffffUL?0:h;}
/* PM2: XuiControl captions (buttons/labels), distinct from XuiText fields. */
static int host_caption(DWORD h,const unsigned short*s){return h?((HOST_TEXT_SET)(ULONG_PTR)(g_fov_base+0x77b80b))(h,s):(int)0x80004005UL;}
static void host_text(DWORD h,const unsigned short*s){if(h)((HOST_TEXT_SET)(ULONG_PTR)(g_fov_base+0x781a47))(h,s);}
/* HOST49: XuiCheckbox check state is a runtime XUI message (XM_SET_CHECKSTATE,
   2001 / 0x7D1), not a serialized Checked property. Use the already-proven
   native XuiSendMessage entry so the PASSWORD row remains visually synced to
   the existing g_host_draft_protected state without changing match logic. */
typedef DWORD (STDCALL *HOST_XUI_SEND)(DWORD,DWORD*);
static void host_checkbox_set(DWORD h,int checked){
 DWORD payload=(DWORD)(checked?1:0),evt[5];
 if(!h)return;
 evt[0]=20;evt[1]=0x000007d1UL;evt[2]=0;evt[3]=4;evt[4]=(DWORD)(ULONG_PTR)&payload;
 ((HOST_XUI_SEND)(ULONG_PTR)(g_fov_base+GUIDE72_SEND_RVA))(h,evt);
}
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
static void host_edit_focus(DWORD owner,DWORD h){
 if(owner&&h){*(DWORD*)(ULONG_PTR)(owner+0x48)=h;*(DWORD*)(ULONG_PTR)(owner+0x4c)=h;}
}
static const unsigned short *host_edit_read(DWORD h){const unsigned short*s=h?((HOST_EDIT_GET)(ULONG_PTR)(g_fov_base+0x5b6a0))(h):0;return s?s:L"";}
static void host39_caret_end(DWORD h){
 const unsigned short *s;DWORD n=0;
 if(!h)return;s=host_edit_read(h);while(n<HOST_PASS_MAX&&s[n])++n;
 g_host39_caret_handle=h;g_host39_caret_pos=n;g_host39_caret_armed=1;
 /* The GUIDE72 dispatcher hook converts this one native SET_TEXT message into
    SET_CARET_POSITION before XUI handles it. If conversion unexpectedly fails,
    setting the same text is harmless and we log the miss. */
 host_edit_set_native(h,s);
 if(g_host39_caret_armed){g_host39_caret_armed=0;host21_lobby_log("HOST39 CARET_MISS handle/pos/show/focus",h,n,g_host_show_password,g_host_owner?host_read(g_host_owner,0x48):0);}
}
static int host_password_copy(unsigned short *d,const unsigned short*s){DWORD i;for(i=0;i<HOST_PASS_MAX&&s[i];++i)d[i]=s[i];d[i]=0;return !s[i];}
#include "private_rules_ui.inc"
static void host_controls(void){
 /* HOST51: the full-width settings row owns input; a noninteractive square
    mirrors its existing protection state. Caption is the static left label. */
 /* CI17: the spinner visual places its caption in the right-hand value
    column. Keep its input/highlight, and use the authored left label with
    the same native HD supersampling as the password-entry caption. */
 if(g_host_access&&((HOST_TEXT_SET)(ULONG_PTR)(g_fov_base+0x77b80b))(g_host_access,L"")>=0)
  host_visible(host_bind(g_host_owner,L"PasswordSettingName"),1);
 if(g_host51_access_mark)((GUIDE72_SET_FN)(ULONG_PTR)(g_fov_base+GUIDE72_SHOW_RVA))(g_host51_access_mark,g_host_draft_protected);
 host_visible(g_host_label,g_host_draft_protected&&!rules_ready);host_visible(g_host_show,g_host_draft_protected);
 host_visible(g_host_masked,g_host_draft_protected&&!g_host_show_password);host_visible(g_host_plain,g_host_draft_protected&&g_host_show_password);
 host_caption(g_host_show,g_host_show_password?L"HIDE PASSWORD":L"SHOW PASSWORD");
 host_caption(g_host_create,g_host_edit?L"APPLY":L"CREATE MATCH");
 host_text(g_host_help,rules_ready?L"Click a number to replace it. Gun damage is in HP.":g_host_edit?L"Changes apply to new joins. Players already connected stay in the match.":L"Your match appears in Server Browser. Choose who can join before creating it.");
}
static void host_prepare(DWORD owner){
 g_host_owner=owner;g_host_edit=g_host_open_edit&&host_is_owner();g_host_open_edit=0;g_host_draft_protected=g_host_protected;g_host_show_password=0;
 g_host51_access_mark=host_bind(owner,L"PasswordCheckMark");
 g_host_access=host_bind(owner,L"btn_Access");g_host_show=host_bind(owner,L"btn_Show");g_host_create=host_bind(owner,L"btn_CreateMatch");
 g_host_masked=host_bind(owner,L"PasswordMasked");g_host_plain=host_bind(owner,L"PasswordVisible");g_host_label=host_bind(owner,L"PasswordLabel");g_host_help=host_bind(owner,L"HostHelp");
 host_edit_text(g_host_masked,g_host_password);host_edit_text(g_host_plain,g_host_password);host_controls();rules_open(owner);
 if(g_host_access){*(DWORD*)(ULONG_PTR)(owner+0x48)=g_host_access;*(DWORD*)(ULONG_PTR)(owner+0x4c)=g_host_access;}
 m109_atomic_line(g_host_edit?"HOST32 EDIT_CONTROLS_PREPARED":"HOST32 CREATE_CONTROLS_PREPARED");
 host21_lobby_log("HOST24 OPTIONS_BIND owner/access/show/apply",owner,g_host_access,g_host_show,g_host_create);
 host21_lobby_log("HOST24 OPTIONS_STATE edit/protected/openedit/back",(DWORD)g_host_edit,(DWORD)g_host_draft_protected,(DWORD)g_host_open_edit,host_read(owner,0xc));
}
static int __thiscall host_init(DWORD o,DWORD a,DWORD b){int r;
 if(!g_host_ready[1])return ((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x2ee50))(o,a,b);
 if(g_host32_creating){
  /* A distinct instance must not execute match-creation/login setup or replace
     the retail pre-create cache. Bind the base scene, then register normally. */
  r=((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x281e0))(o,a,b);
  if(r<0)return r;
  g_host32_edit_owner=o;
  ((HOST_REG)(ULONG_PTR)(g_fov_base+0x23690))(host_read(g_fov_base,0xdb63d8),o,1,0);
 }else r=((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x2ee50))(o,a,b);
 if(r>=0)host_prepare(o);
 return r;
}
static int __thiscall host32_destroy(DWORD o,DWORD flags){
 DWORD cached=host_read(g_fov_base,0xde2d40);int r;
 if(o==g_host32_edit_owner){g_host32_edit_owner=0;g_host_lobby_pending=0;}
 if(o==g_host_owner){rules_selected=0;rules_marker=0;g_host_owner=0;g_host_edit=0;rules_bound=0;}
 r=((HOST32_DESTROY)(ULONG_PTR)(g_fov_base+0x1a670))(o,flags);
 /* Retail destructor unconditionally clears the pre-create singleton. A
    second instance must leave a different, still-live singleton untouched. */
 if(cached&&cached!=o)*(DWORD*)(ULONG_PTR)(g_fov_base+0xde2d40)=cached;
 return r;
}
static int __thiscall host_press(DWORD o,DWORD sender,DWORD extra,DWORD handled){unsigned short pass[HOST_PASS_MAX+1];int ok;
 if(g_host24_option_press_logs++<48){host21_lobby_log("HOST32 OPTIONS_EVENT tick/sender/edit/root",pGetTickCount?pGetTickCount():0,sender,g_host_edit,host_read(o,4));host21_lobby_log("HOST24 OPTIONS_PRESS owner/sender/apply/access",o,sender,g_host_create,g_host_access);host21_lobby_log("HOST24 OPTIONS_PRESS2 show/back/edit/handled",g_host_show,host_read(o,0xc),(DWORD)g_host_edit,handled);}
 if(o==g_host32_edit_owner){DWORD mgr=host_read(g_fov_base,0xdb63d8);
  if(!g_host_edit||!mgr||host_read(mgr,0x68)!=o||host_read(mgr,0x64)){if(handled)*(DWORD*)(ULONG_PTR)handled=1;return 0;}
 }
 if(!g_host_ready[1]||o!=g_host_owner)return ((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x2f7c0))(o,sender,extra,handled);
 if(sender&&sender==rules_reset_button&&rules_bound){
  if(g_host_edit&&!host_is_owner())goto consumed;
  rules_select(-1);rules_defaults(&rules_edit);rules_draft=0;
  for(DWORD i=0;i<RULE_COUNT;i++)rules_show_value(i);
  g_host_draft_protected=0;g_host_show_password=0;
  host_edit_text(g_host_masked,L"");host_edit_text(g_host_plain,L"");host_controls();
  host_text(g_host_help,g_host_edit?L"Defaults selected, including open access. Apply to save.":L"Defaults selected. Create Match to start an open lobby.");
  goto consumed;
 }
 if(rules_press(sender))goto consumed;
 if(sender==g_host_access){g_host_draft_protected=!g_host_draft_protected;host_controls();}
 else if(sender==g_host_show){
  DWORD oldfocus=host_read(o,0x48),target;
  host_password_copy(pass,host_edit_read(g_host_show_password?g_host_plain:g_host_masked));g_host_show_password=!g_host_show_password;
  target=g_host_show_password?g_host_plain:g_host_masked;
  host_edit_text(target,pass);host_controls();host_edit_focus(o,target);host39_caret_end(target);
  host21_lobby_log("HOST35 PASSWORD_FOCUS_TRANSFER owner/target/show/oldfocus",o,target,(DWORD)g_host_show_password,oldfocus);
  for(DWORD i=0;i<=HOST_PASS_MAX;i++)pass[i]=0;
 }else if(sender==g_host_create){
  m109_atomic_line("HOST24 APPLY_MATCH");
  if(g_host_edit&&!host_is_owner()){host_text(g_host_help,L"Only the host can change these options.");goto consumed;}
  ok=host_password_copy(pass,host_edit_read(g_host_show_password?g_host_plain:g_host_masked));
  if(g_host_draft_protected&&(!ok||!pass[0])){host_text(g_host_help,L"Enter a password (1-32 characters), or uncheck Password.");goto clear_pass;}
  if(!rules_collect())goto clear_pass;
  ok=host_apply(g_host_draft_protected,pass,g_host_edit,rules_open_epoch,rules_draft);
  if(ok==-3){host_text(g_host_help,L"Everyone in this lobby needs the Host Options update to use custom rules.");goto clear_pass;}
  if(ok==-2){host_text(g_host_help,L"The lobby changed. Reopen Host Options.");goto clear_pass;}
  if(ok<0){host_text(g_host_help,L"A connected player needs the HOST1 update. Keep Open until they leave.");goto clear_pass;}
  if(!ok){host_text(g_host_help,L"Could not apply Host Options. Please try again.");goto clear_pass;}
  if(rules_ready)host21_lobby_log("HOST RULES committed",rules_draft,g_host_edit,rules_open_epoch,0);
  if(g_host_edit){
   if(!host32_close_edit())host_text(g_host_help,L"Options saved. Could not return to the lobby; try Back.");
  }else{
   /* HOST7: HOST6 proved the retail handler ignores our replacement button
      handle. With the retail scene initializer restored above, use the same
      downstream CreateMatch action as HOST1-HOST5 and test whether the missing
      retail lifecycle state was the actual cause of +0x25D49E. */
   ((MENU_SOUND_FN)(ULONG_PTR)(g_fov_base+0x312b60))();
  }
clear_pass: for(DWORD i=0;i<=HOST_PASS_MAX;i++)pass[i]=0;
 }else if(sender==host_read(o,0xc)){
  if(g_host_edit){host32_close_edit();goto consumed;}
  rules_cancel_create();
  /* Original pre-create Back cancels native session setup and returns to Multiplayer. */
  return ((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x2f7c0))(o,sender,extra,handled);
 }else return ((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x285b0))(o,sender,extra,handled);
consumed: if(handled)*(DWORD*)(ULONG_PTR)handled=1;return 0;
}
/* HOST37: Both password edit controls can lose their native Backspace/Delete path
   after visibility/enable cycling. Intercept only when the active password edit
   actually owns focus, then mutate that field directly before XUI sees the key. */
static int host37_password_key(DWORD message,DWORD key){
 unsigned short pass[HOST_PASS_MAX+1];DWORD n=0,field,focus;
 if(!g_host_owner||!g_host_draft_protected)return 0;
 if(message!=0x0100UL||(key!=0x08UL&&key!=0x2eUL))return 0; /* WM_KEYDOWN, VK_BACK/VK_DELETE */
 field=g_host_show_password?g_host_plain:g_host_masked;
 if(!field)return 0;
 focus=host_read(g_host_owner,0x48);
 if(focus!=field)return 0;
 host_password_copy(pass,host_edit_read(field));while(n<HOST_PASS_MAX&&pass[n])++n;
 if(n){pass[n-1]=0;host_edit_text(field,pass);host39_caret_end(field);host21_lobby_log("HOST39 PASSWORD_DELETE key/len/field/show",key,n,field,g_host_show_password);}
 else host21_lobby_log("HOST39 PASSWORD_DELETE_EMPTY key/field/focus/show",key,field,focus,g_host_show_password);
 for(n=0;n<=HOST_PASS_MAX;n++)pass[n]=0;return 1;
}
static int __thiscall host_focus(DWORD o,DWORD a,DWORD b,DWORD c){return g_host_ready[1]?0:((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x2e8c0))(o,a,b,c);}
static int __thiscall host_nav(DWORD o,DWORD a,DWORD b){return g_host_ready[1]?0:((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x2e950))(o,a,b);}
static int __thiscall host_notify(DWORD o,DWORD a,DWORD b,DWORD c){return g_host_ready[1]?0:((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x2f620))(o,a,b,c);}
static int __thiscall host_frame(DWORD o,DWORD a,DWORD b){int r=((HOST_EVENT2)(ULONG_PTR)(g_fov_base+(g_host_ready[1]?0x28470:0x2f800)))(o,a,b);
 /* HOST50: static assets now carry CREATE MATCH / APPLY directly; retain this runtime reassert as a harmless guard after host_prepare().
    Reassert only this UI caption after the native frame so create/edit mode is
    visible without touching match state or networking. */
 if(o==g_host_owner&&rules_selected)rules_check_focus();
 if(g_host_ready[1]&&o==g_host_owner&&g_host_create&&!rules_bound)host_text(g_host_create,g_host_edit?L"APPLY":L"CREATE MATCH");
 return r;}
static int __thiscall host_show(DWORD o){if(g_host_ready[1])return 0;return ((HOST_EVENT0)(ULONG_PTR)(g_fov_base+0x2eaf0))(o);}
static DWORD g_host21_press_logs,g_host33_frame_logged;
static void host21_lobby_log(const char *tag,DWORD a,DWORD b,DWORD c,DWORD d){char line[240],*q=line;q=m109_cat(q,tag);q=m109_cat(q," a=");q=m109_hex(q,a);q=m109_cat(q," b=");q=m109_hex(q,b);q=m109_cat(q," c=");q=m109_hex(q,c);q=m109_cat(q," d=");q=m109_hex(q,d);*q=0;m109_atomic_line(line);}
static int host32_open_edit(DWORD lobby){
 DWORD mgr=host_read(g_fov_base,0xdb63d8),from,to,oldowner=g_host_owner;int r;
 if(!mgr||!g_host_ready[1]||!host_is_owner()||g_host32_navigating||host_read(mgr,0x68)!=lobby||host_read(mgr,0x64)){
  host21_lobby_log("HOST33 OPEN_REJECT active/modal/host/navigating",mgr?host_read(mgr,0x68):0,mgr?host_read(mgr,0x64):0,host_is_owner(),g_host32_navigating);return 0;
 }
 from=host_read(lobby,4);if(!from){m109_atomic_line("HOST34 OPEN_NO_LOBBY_ROOT");return 0;}
 g_host32_navigating=1;g_host_open_edit=1;
 if(!g_host32_edit_owner){
  g_host32_creating=1;
  /* Exact native PrivateMatch factory arguments, but without the opener's
     singleton shortcut. The UI manager retains ownership of the new scene. */
  r=((HOST32_FACTORY)(ULONG_PTR)(g_fov_base+0x1fea0))(mgr,g_fov_base+0xb0d360,g_fov_base+0xde2b38,1,0,host_read(lobby,0x2c),host_read(lobby,0x30));
  g_host32_creating=0;
  host21_lobby_log("HOST32 CREATE_EDIT result/owner/precreate/lobby",(DWORD)r,g_host32_edit_owner,host_read(g_fov_base,0xde2d40),lobby);
  if(r<0||!g_host32_edit_owner)goto fail;
  /* Match retail cached-page ownership; destructor hook invalidates our cache. */
  *(BYTE*)(ULONG_PTR)(g_host32_edit_owner+0x27)=1;
  *(BYTE*)(ULONG_PTR)(g_host32_edit_owner+0x28)=0;
 }else{
  *(DWORD*)(ULONG_PTR)(g_host32_edit_owner+0x2c)=host_read(lobby,0x2c);
  *(DWORD*)(ULONG_PTR)(g_host32_edit_owner+0x30)=host_read(lobby,0x30);
  ((HOST_REG)(ULONG_PTR)(g_fov_base+0x23690))(mgr,g_host32_edit_owner,1,0);
  host_prepare(g_host32_edit_owner);
 }
 to=host_read(g_host32_edit_owner,4);
 /* Shadowrun renders the standalone root selected by mgr+0x68 (retail
    RVA 0x23615). These scenes have no XUI parent. The factory initializer /
    reopen registration above selects this root; XuiSceneNavigateForward is
    for a different, parented scene topology and must not be used here. */
 host21_lobby_log("HOST34 OPEN_TOPLEVEL active/from/to/parent",host_read(mgr,0x68),from,to,host_parent(to));
 if(!to||host_read(mgr,0x68)!=g_host32_edit_owner||host_read(mgr,0x64))goto fail;
 g_host32_navigating=0;g_host_open_edit=0;
 ((MENU_SOUND_FN)(ULONG_PTR)(g_fov_base+0x277d0))();return 1;
fail:
 g_host_open_edit=0;g_host_edit=0;g_host_owner=oldowner;
 /* Restore the game manager without re-running lobby/session initialization. */
 ((HOST_REG)(ULONG_PTR)(g_fov_base+0x23690))(mgr,lobby,1,1);
 g_host32_navigating=0;m109_atomic_line("HOST32 OPEN_FAILED_LOBBY_RESTORED");return 0;
}
static int host32_close_edit(void){
 DWORD mgr=host_read(g_fov_base,0xdb63d8),from,to;
 if(!mgr||!g_host32_edit_owner||g_host_owner!=g_host32_edit_owner||!g_host_lobby||g_host32_navigating)return 0;
 if(host_read(mgr,0x68)!=g_host_owner||host_read(mgr,0x64))return 0;
 from=host_read(g_host_owner,4);to=host_read(g_host_lobby,4);g_host32_navigating=1;
 /* Restore the standalone lobby root without scene-tree transitions or
    re-running lobby/session initialization. No outgoing animation was played. */
 ((HOST_REG)(ULONG_PTR)(g_fov_base+0x23690))(mgr,g_host_lobby,1,1);
 host21_lobby_log("HOST34 CLOSE_TOPLEVEL active/from/to/parent",host_read(mgr,0x68),from,to,host_parent(to));
 if(host_read(mgr,0x68)!=g_host_lobby||host_read(mgr,0x64)){g_host32_navigating=0;return 0;}
 if(g_host32_edit_owner)*(DWORD*)(ULONG_PTR)(g_host32_edit_owner+0x38)=0;
 g_host_edit=0;g_host_open_edit=0;g_host_lobby_pending=0;g_host32_navigating=0;
 ((MENU_SOUND_FN)(ULONG_PTR)(g_fov_base+0x277d0))();return 1;
}
static int __thiscall host_lobby_init(DWORD o,DWORD a,DWORD b){int r=((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x2cc10))(o,a,b);
 if(g_host_ready[2]){
  g_host_lobby=o;g_host_lobby_button=host_bind(o,L"btn_HostOptions");
  g_host_lobby_select=host_bind(o,L"XboxSelectButton");g_host_lobby_back=host_bind(o,L"XboxBackButton");
  g_host_lobby_pending=0;g_host_open_edit=0;g_host33_frame_logged=0;mp1_lobby(o,1);rules_lobby_heading(o,1);
  host_visible(g_host_lobby_button,host_is_owner());
  host21_lobby_log("HOST32 LOBBY_INIT owner/host/select/back",o,g_host_lobby_button,g_host_lobby_select,g_host_lobby_back);
 }return r;
}
/* XUI_NOTIFY_PRESSING (notify 7) is emitted by retail RVA 0x78A327
 * before press animation/capture and before notify 1. data+4 is its explicit
 * cancel result, read by 0x78A327 and honored by 0x78A3C3. Handle ONLY our exact
 * control; the native Back button and its input are never synthesized/claimed. */
static int __thiscall host33_lobby_dispatch(DWORD o,DWORD evt){
 DWORD payload,data,mgr;
 if(o==g_host_lobby&&g_host_lobby_button&&host_read(evt,4)==0xe&&host_read(evt,12)>=16){
  payload=host_read(evt,16);
  if(payload&&host_read(payload,0)==7&&host_read(payload,4)==g_host_lobby_button&&host_read(payload,8)>=12){
   data=host_read(payload,12);
   if(data){
    *(DWORD*)(ULONG_PTR)(data+4)=1;*(DWORD*)(ULONG_PTR)(evt+8)=1;
    mgr=host_read(g_fov_base,0xdb63d8);
    if(host_is_owner()&&mgr&&host_read(mgr,0x68)==o&&!host_read(mgr,0x64))g_host_lobby_pending=1;
    host21_lobby_log("HOST33 EARLY_PRESS tick/active/host/queued",pGetTickCount?pGetTickCount():0,mgr?host_read(mgr,0x68):0,g_host_lobby_button,g_host_lobby_pending);
    return 0;
   }
  }
 }
 return ((HOST_EVENT1)(ULONG_PTR)g_host33_dispatch_original)(o,evt);
}
static int __thiscall host_lobby_frame(DWORD o,DWORD a,DWORD b){
 if(o==g_host_lobby){
  if(!g_host33_frame_logged++){host21_lobby_log("HOST33 LOBBY_FRAME owner/root/host/tick",o,host_read(o,4),host_is_owner(),pGetTickCount?pGetTickCount():0);}
  if(g_host_lobby_pending){g_host_lobby_pending=0;host32_open_edit(o);}
 }
 {int r=((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x2c040))(o,a,b);if(o==g_host_lobby){mp1_lobby(o,0);rules_lobby_heading(o,0);}return r;}
}
static int __thiscall host_lobby_press(DWORD o,DWORD s,DWORD e,DWORD h){
 if(g_host21_press_logs++<48){
  DWORD mgr=host_read(g_fov_base,0xdb63d8);
  host21_lobby_log("HOST33 LATE_PRESS sender/host/select/back",s,g_host_lobby_button,g_host_lobby_select,g_host_lobby_back);
  host21_lobby_log("HOST33 LATE_STATE tick/active/owner/pending",pGetTickCount?pGetTickCount():0,mgr?host_read(mgr,0x68):0,host_is_owner(),g_host_lobby_pending);
 }
 if(o==g_host_lobby&&g_host_lobby_button&&s==g_host_lobby_button){
  if(host_is_owner())g_host_lobby_pending=1;
  if(h)*(DWORD*)(ULONG_PTR)h=1;return 0;
 }
 if(o==g_host_lobby&&s==g_host_lobby_back)g_host_lobby_pending=0;
 return ((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x2cd00))(o,s,e,h);
}
static int __thiscall host_gate_press(DWORD o,DWORD s,DWORD e,DWORD h){
 if(g_host_ready[3]&&host_gateway_press(o,s,e,h))return 0;
 return ((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x5bee0))(o,s,e,h);
}
static int __thiscall host_gate_frame(DWORD o,DWORD a,DWORD b){int r=((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x28470))(o,a,b);if(g_host_ready[3])host_gateway_tick(o);return r;}
static __declspec(noinline) int host_patch_asset(DWORD addr,DWORD size){DWORD i,j,h=2166136261UL,old=0,tmp=0,changed=0;BYTE*b=(BYTE*)(ULONG_PTR)addr;const BYTE*data;DWORD target;MEMORY_BASIC_INFORMATION_LITE m;
 if(!g_host_installed)return 0;
 for(i=0;i<sizeof(host_assets)/sizeof(host_assets[0]);i++)if(host_assets[i].size==size)break;
 if(i==sizeof(host_assets)/sizeof(host_assets[0])||!guide72_range(addr,size,0))return 0;
 for(j=0;j<size;j++)h=(h^b[j])*16777619UL;
 for(i=0;i<sizeof(host_assets)/sizeof(host_assets[0]);i++)if(host_assets[i].size==size&&(host_assets[i].original==h||host_assets[i].patched==h||(host_assets[i].kind==1&&(h==HOST32_EDIT_HASH||h==RULES_host_asset_0_FNV||h==RULES_host32_edit_asset_FNV))))break;
 if(i==sizeof(host_assets)/sizeof(host_assets[0]))return 0;
 /* HOST20 / 199.23.1: restore the corrected HOST4 lobby asset only after
    the exact retail PrivateMatch_Lobby vtable has been found and hooked.
    If the scan is not unique, preserve the retail lobby bytes unchanged. */
 if(host_assets[i].kind==2&&!g_host_lobby_hooks)return 0;
 data=host_assets[i].data;target=host_assets[i].patched;
 if(host_assets[i].kind==1&&g_host32_creating){data=host32_edit_asset;target=HOST32_EDIT_HASH;}
 if(host_assets[i].kind==1&&rules_ready){data=g_host32_creating?rules_host32_edit_asset:rules_host_asset_0;target=g_host32_creating?RULES_host32_edit_asset_FNV:RULES_host_asset_0_FNV;}
 if(h!=target){
  if(!pVirtualQuery(b,&m,sizeof(m)))return 0;
  if(m.Type==0x40000UL||!guide72_range(addr,size,1)){if(!pVirtualProtect(b,size,m.Type==0x20000UL?4:8,&old))return 0;changed=1;}
  for(j=0;j<size;j++)b[j]=data[j];if(changed)pVirtualProtect(b,size,old,&tmp);
 }
 g_host_ready[host_assets[i].kind]=1;m109_atomic_line("HOST1 native layout applied");return 1;
}
static struct {DWORD rva,original;void*target;} host_vpatches[]={
 {0xb0d534,0x1a670,(void*)host32_destroy},
 {0xb0d4ec,0x2ee50,(void*)host_init},{0xb0d4f0,0x2f7c0,(void*)host_press},
 {0xb0d4f4,0x2e8c0,(void*)host_focus},{0xb0d500,0x2f800,(void*)host_frame},
 {0xb0d508,0x2e950,(void*)host_nav},{0xb0d50c,0x2f620,(void*)host_notify},{0xb0d52c,0x2eaf0,(void*)host_show},
 {0xb0d188,0x5bee0,(void*)host_gate_press},{0xb0d198,0x28470,(void*)host_gate_frame}
};
/* HOST20: HOST1-HOST4 used three PrivateMatch_Lobby vtable hooks, but HOST5
   deliberately removed their fixed table entries during the crash bisection.
   Rather than guessing those old RVAs, locate the one retail vtable region that
   contains all three already-known native targets. The search is restricted to
   the same .rdata neighborhood as the other XUI class vtables and fails closed
   unless exactly one candidate exists. */
static int host_find_lobby_slots(DWORD *oi,DWORD *op,DWORD *of){
 DWORD lo=g_fov_base+0x00b00000UL,hi=g_fov_base+0x00b20000UL;
 DWORD init=g_fov_base+0x2cc10,press=g_fov_base+0x2cd00,frame=g_fov_base+0x2c040;
 DWORD p,q,pi=0,pp=0,pf=0,fi=0,fp=0,ff=0,hits=0;
 for(p=lo+0x40;p+0x80<hi;p+=4){
  if(host_read(p,0)!=init)continue;pi=p;pp=pf=0;
  for(q=p-0x40;q<=p+0x80;q+=4){DWORD v=host_read(q,0);
   if(v==press){if(pp&&pp!=q){pp=0xffffffffUL;break;}pp=q;}
   if(v==frame){if(pf&&pf!=q){pf=0xffffffffUL;break;}pf=q;}
  }
  if(pp&&pp!=0xffffffffUL&&pf&&pf!=0xffffffffUL){++hits;fi=pi;fp=pp;ff=pf;}
 }
 if(hits!=1||!fi||!fp||!ff||fi==fp||fi==ff||fp==ff)return 0;
 *oi=fi;*op=fp;*of=ff;return 1;
}
static int host_install_lobby_hooks(void){DWORD i,p,f,oldi,oldp,oldf,v;
 if(!host_find_lobby_slots(&i,&p,&f)){m109_atomic_line("HOST32 lobby vtable scan not unique; retail lobby preserved");return 0;}
 if(host_read(i-4,0)!=g_fov_base+0x9ff0){m109_atomic_line("HOST33 dispatcher signature mismatch; retail lobby preserved");return 0;}
 g_host33_dispatch_original=host_read(i-4,0);
 oldi=host_read(i,0);oldp=host_read(p,0);oldf=host_read(f,0);
 v=(DWORD)(ULONG_PTR)host_lobby_init;if(!guide72_patch(i,(BYTE*)&v,4))goto fail;
 v=(DWORD)(ULONG_PTR)host_lobby_press;if(!guide72_patch(p,(BYTE*)&v,4)){guide72_patch(i,(BYTE*)&oldi,4);goto fail;}
 v=(DWORD)(ULONG_PTR)host_lobby_frame;if(!guide72_patch(f,(BYTE*)&v,4)){guide72_patch(p,(BYTE*)&oldp,4);guide72_patch(i,(BYTE*)&oldi,4);goto fail;}
 v=(DWORD)(ULONG_PTR)host33_lobby_dispatch;
 if(!guide72_patch(i-4,(BYTE*)&v,4)){guide72_patch(f,(BYTE*)&oldf,4);guide72_patch(p,(BYTE*)&oldp,4);guide72_patch(i,(BYTE*)&oldi,4);goto fail;}
 g_host_lobby_slot_init=i;g_host_lobby_slot_press=p;g_host_lobby_slot_frame=f;g_host_lobby_hooks=1;
 host21_lobby_log("HOST32 SLOTS init/press/frame/base",i,p,f,g_fov_base);m109_atomic_line("HOST33 lobby hooks installed; early exact-button notification active");return 1;
fail:m109_atomic_line("HOST32 lobby vtable patch failed; retail lobby preserved");return 0;
}
static __declspec(noinline) void host_install(void){DWORD i,value,count=sizeof(host_vpatches)/sizeof(host_vpatches[0]);
 if(g_host_installed||!g_menu_installed)return;
 {static const BYTE sig[]={0x55,0x8b,0xec,0x8a,0x45,0x14};
  for(i=0;i<sizeof(sig);i++)if(*(BYTE*)(ULONG_PTR)(g_fov_base+0x784943+i)!=sig[i]){m109_atomic_line("HOST32 navigation signature mismatch; feature not installed");return;}}

 for(i=0;i<count;i++)if(host_read(g_fov_base,host_vpatches[i].rva)!=g_fov_base+host_vpatches[i].original){m109_atomic_line("HOST1 signature mismatch; feature not installed");return;}
 for(i=0;i<count;i++){value=(DWORD)(ULONG_PTR)host_vpatches[i].target;if(!guide72_patch(g_fov_base+host_vpatches[i].rva,(BYTE*)&value,4)){
  while(i){i--;value=g_fov_base+host_vpatches[i].original;guide72_patch(g_fov_base+host_vpatches[i].rva,(BYTE*)&value,4);}m109_atomic_line("HOST1 install rolled back");return;
 }}
 host_install_lobby_hooks();
 g_host_installed=1;m109_atomic_line("HOST51 199.23.32 Advanced Setup-style Host Options; HOST50 behavior/networking preserved");m109_atomic_line("HOST50 199.23.31 HOST49 baseline + static CREATE MATCH/APPLY XUR captions; HOST39 network core preserved");
}
