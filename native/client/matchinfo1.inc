/* MI6: diagnostics-only MATCH INFO. Chat history stays in the chat panel.
 * No gameplay/network exports, bindings, controller polling or HUD changes.
 * Reuses the native Party scene lifecycle, with its social actions removed.
 */
#include "matchinfo_asset.inc"
#include "matchinfo_roster.inc"
#include "matchinfo_signatures.inc"
#include "matchinfo_map.inc"
static DWORD g_mi_installed,g_mi_ready,g_mi_owner,g_mi_info,g_mi_roster,g_mi_lineage,g_mi_tick,g_mi_logs;
static DWORD g_mi_bound_cont,g_mi_click_other,g_mi_click_done;
static DWORD g_mi_chat,g_mi_chat_page,g_mi_chat_pages,g_mi_chat_connection;
static DWORD g_mi_chat_toggle,g_mi_chat_older,g_mi_chat_newer;
static DWORD g_mi_write_all,g_mi_write_team;
static WORD g_mi_info_text[1024],g_mi_roster_text[1024],g_mi_lineage_text[1024];
typedef int (STDCALL *MI_POSITION)(DWORD,const float*);
typedef int (STDCALL *MI_BOUNDS)(DWORD,float,float);
/* KBM32: content spans 180..930 on a 1175-wide canvas, centered at 555.
 * Move the complete Match Info presentation to 587.5 without resizing it.
 * The asset's panel/header/Back vectors use this same authored-unit shift. */
#define MI_CENTER_X 32.5f

static int CDECL mi_patch_asset(DWORD buffer,DWORD size){
 DWORD i,h=2166136261UL,old=0,tmp=0,changed=0;MEMORY_BASIC_INFORMATION_LITE m;
 BYTE *b=(BYTE*)(ULONG_PTR)buffer;
 if(!g_mi_installed||size!=MI_ASSET_SIZE||!guide72_range(buffer,size,0))return 0;
 for(i=0;i<size;i++)h=(h^b[i])*16777619UL;
 if(h==MI_ASSET_PATCHED){g_mi_ready=1;return 1;}
 if(h!=MI_ASSET_ORIGINAL)return 0;
 if(!pVirtualQuery(b,&m,sizeof(m)))return 0;
 if(m.Type==0x40000UL||!guide72_range(buffer,size,1)){
  if(!pVirtualProtect(b,size,m.Type==0x20000UL?0x04:0x08,&old))return 0;
  changed=1;
 }
 for(i=0;i<size;i++)b[i]=mi_asset[i];
 if(changed)pVirtualProtect(b,size,old,&tmp);
 g_mi_ready=1;m109_atomic_line("MI6 native MATCH INFO resource applied in private memory");return 1;
}
static void mi_add(WORD *out,DWORD cap,const WORD *text){
 DWORD i=0,j=0;while(i+1<cap&&out[i])i++;
 while(i+1<cap&&text[j])out[i++]=text[j++];out[i]=0;
}
static int mi_same(const WORD *a,const WORD *b){DWORD i;for(i=0;i<1024;i++){if(a[i]!=b[i])return 0;if(!a[i])return 1;}return 1;}
static void mi_update(DWORD h,WORD *old,const WORD *text){DWORD i;if(!h||mi_same(old,text))return;host_text(h,text);for(i=0;i<1023&&text[i];i++)old[i]=text[i];old[i]=0;}
static void mi_number(WORD *s,DWORD cap,DWORD n){char a[16];WORD w[16];DWORD i;u32dec(a,n);for(i=0;i<15&&a[i];i++)w[i]=(WORD)a[i];w[i]=0;mi_add(s,cap,w);}
static DWORD local_instance_tag(void);
static int mi_session_active(void);
static DWORD g_mi_ping_colour[16],g_mi_ping_count,g_mi_server_mode;
static DWORD mi_ping_colour(int measured,DWORD ms){return !measured?0xff87919eUL:ms<80?0xff55d487UL:ms<150?0xffedc655UL:0xffef7272UL;}
static int mi_allowed(void){
 DWORD base=g_fov_base,m,o,vt;int ok;
 if(!g_mi_installed||!base||!mi_session_active())return 0;
 m=host_read(base,0xdb63d8);if(!guide72_range(m,0x70,0))return 0;
 o=host_read(m,0x64);if(!o)o=host_read(m,0x68);
 if(!guide72_range(o,0x54,0))return 0;
 /* A pending join can coexist with the old party's native state 7. Explicit
  * front-end scenes are never a lobby, even during that overlap. */
 if(o==host_read(base,0xde7e30)||o==host_read(base,0xde2f58)||o==host_read(base,0xde1cd8))return 0;
 vt=host_read(o,0);
 if(vt==base+0xb0d17c||(vt==base+0xb0d4e4&&!g_host_edit))return 0;
 ((MI_ROSTER_LOCK)(ULONG_PTR)(base+0x231550))();
 ok=guide72_range(base+0x153e520,0x6c,0)&&host_read(base+0x153e520,0x68)==7;
 ((MI_ROSTER_LOCK)(ULONG_PTR)(base+0x231560))();return ok;
}
static void mi_button(DWORD o,int show){DWORD h;
 if(!guide72_range(o,0x54,0))return;h=host_read(o,0x14);if(h)host_visible(h,show);
}
static void mi_buttons_tick(void){DWORD m,a,b;int show;
 if(!g_mi_installed||!guide72_range(g_fov_base+0xdb63d8,4,0))return;
 m=host_read(g_fov_base,0xdb63d8);if(!guide72_range(m,0x70,0))return;
 a=host_read(m,0x64);b=host_read(m,0x68);show=mi_allowed();mi_button(a,show);if(b!=a)mi_button(b,show);
}
static int cn_peer_rtt(DWORD,DWORD,DWORD*);
static DWORD cn_peer_route(DWORD,DWORD);
typedef struct {DWORD dedicated,measured,ms,route;} MI_SERVER_PING;
static void ms_capture(MI_SERVER_PING*);
/* Host-relative measurements: remote rows are fresh self-reports. */
typedef struct {DWORD valid,host_id,is_host,measured,ms,route,connection;BYTE sid[8];} HM1_SAMPLE;
static void hm1_capture(HM1_SAMPLE*);
static void hm1_row(DWORD,DWORD,const HM1_SAMPLE*,HM1_SAMPLE*);
/* Lobby heading and Match Info read the active private session. The UI never
 * reads admission credentials, pending host edits, or individual player data. */
static void rules_lobby_heading(DWORD o,int force){
 static DWORD heading,last_count,last_tick;
 DWORD now=pGetTickCount?pGetTickCount():0;
 if(force){DWORD next=host_bind(o,L"txt_hdr");if(next!=heading)last_count=0;heading=next;}
 if(!heading||(!force&&(DWORD)(now-last_tick)<500))return;
 last_tick=now;
 RULE_SET values;DWORD count=rules_view_snapshot(&values)==2?rules_change_count(&values):0;
 if(count==last_count&&(!force||!count))return;
 WORD title[96]=L"PRIVATE MATCH";
 if(count){
  mi_add(title,96,L"  |  ");mi_number(title,96,count);
  mi_add(title,96,count==1?L" CUSTOM RULE  (MATCH INFO)":L" CUSTOM RULES  (MATCH INFO)");
 }
 if(host_caption(heading,title)>=0)last_count=count;
}
static DWORD mi_rules_button,mi_rules_page,mi_rules_shown;
static int mi_place(DWORD h,float x,float y,float width,float height);
static void mi_rules_layout(int page){
 mi_place(g_mi_info,180,135,page?365:470,410);
 mi_place(g_mi_roster,page?555:670,135,page?370:140,410);
 host_visible(g_mi_lineage,!page);
}
static void mi_rules_value(WORD *out,DWORD i,WORD n){
 if(i<RULE_DAMAGE)mi_add(out,1024,n?L"On":L"Off");
 else {WORD text[12];rules_value_text(text,i,n);mi_add(out,1024,text);}
}
static void mi_rules_rows(const RULE_SET *s,int known,WORD *left,WORD *right){
 left[0]=right[0]=0;
 if(!known){mi_add(left,1024,L"Waiting for host settings...");return;}
 DWORD count=rules_change_count(s),row=0;
 if(!count){mi_add(left,1024,L"All gameplay settings use their defaults.");return;}
 mi_add(left,1024,L"Default  >  Lobby value\r\n\r\n");
 mi_add(right,1024,L"\r\n\r\n");
 for(DWORD i=0;i<RULE_COUNT;i++)if(s->value[i]!=rules_fields[i].original){
  WORD *out=row<11?left:right;
  mi_add(out,1024,rules_fields[i].label);mi_add(out,1024,L"     ");
  mi_rules_value(out,i,rules_fields[i].original);mi_add(out,1024,L"  >  ");
  mi_rules_value(out,i,s->value[i]);mi_add(out,1024,L"\r\n");row++;
 }
}
static void mi_rules_switch(DWORD o,int page){
 mi_rules_page=page;mi_rules_layout(page);
 host_caption(host_bind(o,L"frame_header_text"),page?L"MATCH RULES":L"MATCH INFO");
 host_caption(mi_rules_button,page?L"PLAYER LIST":L"MATCH RULES");
}
static void mi_short(WORD *out,DWORD cap,const WORD *text,DWORD limit){
 WORD part[64];DWORD i;for(i=0;i<limit&&text[i];i++)part[i]=text[i];
 if(text[i]){part[i++]='.';part[i++]='.';part[i++]='.';}part[i]=0;mi_add(out,cap,part);
}
static void mi_format(const MI_ROSTER_SNAPSHOT *s,WORD *info,WORD *roster,WORD *lineage){
 DWORD i,tag=local_instance_tag();HM1_SAMPLE host;info[0]=roster[0]=lineage[0]=0;
 g_mi_ping_count=0;hm1_capture(&host);g_mi_server_mode=1;
 if(!s->connected){mi_add(info,1024,L"NOT CURRENTLY IN A MATCH");return;}
 mi_add(info,1024,L"NETWORK PLAYERS");
 if(s->complete){mi_add(info,1024,L" (");mi_number(info,1024,s->count);mi_add(info,1024,L")");}
 if(s->mode_label[0]){mi_add(info,1024,L"  |  ");mi_short(info,1024,s->mode_label,20);}
 mi_add(info,1024,L"\r\nMAP: ");
 if(s->map_label[0])mi_short(info,1024,s->map_label,36);else mi_add(info,1024,L"Not available");
 mi_add(info,1024,L"\r\nNAT: Not measured\r\nPLAYER / TEAM");
 mi_add(roster,1024,L"\r\n\r\n\r\nPING TO HOST");mi_add(lineage,1024,L"\r\n\r\n\r\nROUTE");
 if(!s->complete){mi_add(info,1024,L"\r\nRoster updating...");return;}
 g_mi_ping_count=s->count;
 for(i=0;i<s->count;i++){
  const MI_ROSTER_PLAYER *p=&s->player[i];int self=p->xuid_lo==tag&&p->xuid_hi==0x53485255UL;
  mi_add(info,1024,L"\r\n");mi_add(info,1024,p->name);
  mi_add(info,1024,p->team==0?L"  [RNA]":p->team==1?L"  [Lineage]":L"  [Unassigned]");
  {HM1_SAMPLE row;hm1_row(p->xuid_lo,p->xuid_hi,&host,&row);
   g_mi_ping_colour[i]=mi_ping_colour(row.measured,row.ms);mi_add(roster,1024,L"\r\n");
   if(row.measured){mi_number(roster,1024,row.ms);mi_add(roster,1024,L" ms");}
   else mi_add(roster,1024,L"Not measured");
   mi_add(lineage,1024,row.is_host?L"\r\nHost":row.route==3?L"\r\nLAN direct":row.route==2?L"\r\nRelay":row.route==1?L"\r\nDirect":L"\r\nUnknown");
  }
 }
}
static void mi_refresh(DWORD o,int force){
 static MI_ROSTER_SNAPSHOT s;static WORD info[1024],roster[1024],lineage[1024];static DWORD busy;DWORD now=pGetTickCount?pGetTickCount():0,mgr;
 if(busy||o!=g_mi_owner||!g_mi_info||!g_mi_roster)return;
 mgr=host_read(g_fov_base,0xdb63d8);
 if(!mgr||(host_read(mgr,0x64)!=o&&host_read(mgr,0x68)!=o))return;
 if(!force&&pGetTickCount&&(DWORD)(now-g_mi_tick)<1000)return;
 if(g_pm_profile){
  if(mi_rules_shown){host_visible(mi_rules_button,0);mi_rules_shown=0;}
  if(mi_rules_page){mi_rules_page=0;mi_rules_layout(0);}
  pm_refresh(o,force);return;
 }
 RULE_SET values;int state=rules_view_snapshot(&values);
 if(mi_rules_button&&(force||mi_rules_shown!=(state!=0))){
  mi_rules_shown=state!=0;host_visible(mi_rules_button,mi_rules_shown);
  if(mi_rules_shown){host_caption(mi_rules_button,mi_rules_page?L"PLAYER LIST":L"MATCH RULES");if(force)host_edit_focus(o,mi_rules_button);}
  else if(mi_rules_page||host_read(o,0x48)==mi_rules_button)host_edit_focus(o,host_read(o,0xc));
 }
 if(mi_rules_page&&!state)mi_rules_switch(o,0);
 if(mi_rules_page){
  g_mi_tick=now;mi_rules_rows(&values,state==2,info,roster);
  mi_update(g_mi_info,g_mi_info_text,info);mi_update(g_mi_roster,g_mi_roster_text,roster);return;
 }
 busy=1;g_mi_tick=now;mi_roster_capture(g_fov_base,&s);if(s.connected&&s.complete)mi_map_capture(g_fov_base,s.map_label,260);mi_format(&s,info,roster,lineage);

 mi_update(g_mi_info,g_mi_info_text,info);mi_update(g_mi_roster,g_mi_roster_text,roster);mi_update(g_mi_lineage,g_mi_lineage_text,lineage);busy=0;
}
static int mi_place(DWORD h,float x,float y,float width,float height){float p[3];p[0]=x+MI_CENTER_X;p[1]=y;p[2]=0;
 return h&&((MI_POSITION)(ULONG_PTR)(g_fov_base+0x781239))(h,p)>=0&&((MI_BOUNDS)(ULONG_PTR)(g_fov_base+0x783298))(h,width,height)>=0;
}
static int __thiscall mi_init(DWORD o,DWORD a,DWORD b){
 static const WORD *hide[]={L"btn_Access",L"btn_Show",L"btn_CreateMatch",L"PasswordMasked",L"PasswordVisible",L"PasswordCheckOutline",L"PasswordCheckMark",L"XboxSelectButton",L"MI_WriteAll",L"MI_WriteTeam"};
 DWORD i,h,back,info,roster,lineage;int r;
 /* A foreign asset must never run Party actions under a MATCH INFO caption. */
 if(!g_mi_ready||(info=host_bind(o,L"MI_Info"))==0||(roster=host_bind(o,L"MI_Roster"))==0||(lineage=host_bind(o,L"MI_Lineage"))==0){
  m109_atomic_line("MI6 unsupported Party resource; MATCH INFO not opened");return (int)0x80004005UL;
 }
 r=((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x281e0))(o,a,b);if(r<0)return r;
 back=host_read(o,0xc);if(!back)return (int)0x80004005UL;
 for(i=0;i<sizeof(hide)/sizeof(hide[0]);i++){h=host_bind(o,hide[i]);host_visible(h,0);}
 host_caption(host_bind(o,L"frame_header_text"),g_pm_profile?L"PLAYER INFO":L"MATCH INFO");
 host_text(info,L"");host_text(roster,L"");host_text(lineage,L"");host_visible(info,1);host_visible(roster,1);host_visible(lineage,1);
 if(!mi_place(host_bind(o,L"HostSettingsPanel"),150,0,875,660)||!mi_place(info,180,135,470,410)||!mi_place(roster,670,135,140,410)||!mi_place(lineage,830,135,170,410))return (int)0x80004005UL;
 g_mi_owner=o;g_mi_info=info;g_mi_roster=roster;g_mi_lineage=lineage;g_mi_info_text[0]=g_mi_roster_text[0]=g_mi_lineage_text[0]=0;
 g_mi_chat=g_mi_chat_page=g_mi_chat_connection=0;g_mi_chat_pages=1;
 g_mi_chat_toggle=g_mi_chat_older=g_mi_chat_newer=0;
 g_mi_write_all=g_mi_write_team=0;
 mi_rules_page=mi_rules_shown=0;mi_rules_button=host_bind(o,L"btn_CreateMatch");
 if(!mi_place(mi_rules_button,430,570,184,36))mi_rules_button=0;
 *(DWORD*)(ULONG_PTR)(o+0x48)=back;*(DWORD*)(ULONG_PTR)(o+0x4c)=back;
 *(DWORD*)(ULONG_PTR)(g_fov_base+0xde4a44)=o;
 ((HOST_REG)(ULONG_PTR)(g_fov_base+0x23690))(host_read(g_fov_base,0xdb63d8),o,1,0);
 mi_refresh(o,1);
 if(g_mi_logs++<16)m109_atomic_line("CI14 MATCH INFO bound; live selected map; CI13 LAN routing retained; NAT not measured");
 return r;
}
static int __thiscall mi_frame(DWORD o,DWORD a,DWORD b){
 int r=((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x28470))(o,a,b);mi_refresh(o,0);return r;
}
static int __thiscall mi_press(DWORD o,DWORD sender,DWORD extra,DWORD handled){
 if(!g_pm_profile&&o==g_mi_owner&&mi_rules_shown&&sender&&
    (sender==mi_rules_button||(mi_rules_page&&sender==host_read(o,0xc)))){
  RULE_SET values;mi_rules_switch(o,!mi_rules_page&&rules_view_snapshot(&values)!=0);
  mi_refresh(o,1);if(handled)*(DWORD*)(ULONG_PTR)handled=1;return 0;
 }
 if(sender&&sender==host_read(o,0xc))return ((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x285b0))(o,sender,extra,handled);
 if(handled)*(DWORD*)(ULONG_PTR)handled=1;return 0;
}
static void __thiscall mi_show(DWORD o){*(BYTE*)(ULONG_PTR)(o+0x50)=1;}
static void CDECL mi_bound(DWORD o){DWORD h;if(!g_mi_installed)return;h=host_read(o,0x14);if(h){((HOST_TEXT_SET)(ULONG_PTR)(g_fov_base+0x77b80b))(h,L"MATCH INFO");host_visible(h,mi_allowed());}}
static void CDECL mi_open(DWORD o,DWORD handled){
 if(!mi_allowed()){if(handled)*(DWORD*)(ULONG_PTR)handled=1;return;}
 g_pm_profile=0;
 int r=((MENU_OPEN_FN)(ULONG_PTR)(g_fov_base+0x21910))(host_read(o,0x2c),host_read(o,0x30),1);
 if(r<0)m109_atomic_line("MI6 MATCH INFO native open failed; current match unchanged");
 else {if(g_mi_owner==host_read(g_fov_base,0xde4a44)&&guide72_range(g_mi_owner,0x54,0)&&host_read(g_mi_owner,0)==g_fov_base+0xb0c464){mi_rules_switch(g_mi_owner,0);mi_refresh(g_mi_owner,1);}
  ((MENU_SOUND_FN)(ULONG_PTR)(g_fov_base+0x277d0))();}
 if(handled)*(DWORD*)(ULONG_PTR)handled=1;
}
__declspec(naked) static void mi_bound_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push esi
 call mi_bound
 add esp,4
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 pop edi
 mov byte ptr [esi+50h],1
 xor eax,eax
 jmp dword ptr [g_mi_bound_cont]
}}
__declspec(naked) static void mi_click_wrap(void){__asm{
 cmp dword ptr [esi+14h],0
 je other
 cmp eax,dword ptr [esi+14h]
 jne other
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push dword ptr [ebx+72]
 push esi
 call mi_open
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jmp dword ptr [g_mi_click_done]
other:
 jmp dword ptr [g_mi_click_other]
}}
static int mi_helpers(DWORD base){
 DWORD i,j;BYTE expected[32];
 for(i=0;i<sizeof(mi_signatures)/sizeof(mi_signatures[0]);i++){
  for(j=0;j<mi_signatures[i].size;j++)expected[j]=mi_signatures[i].bytes[j];
  for(j=0;j+4<=mi_signatures[i].size;j++)if(mi_signatures[i].relocations&(1UL<<j))*(DWORD*)(expected+j)+=base-0x400000UL;
  if(!guide72_signature(base+mi_signatures[i].rva,expected,mi_signatures[i].size))return 0;
 }
 return mi_roster_signatures(base);
}
static void mi_install(void){
 static const DWORD retail[]={0x9680,0xd5f0,0x3dae0,0x3e3e0,0x3da10,0x27970,0x9900,0x3e570,0x27980,0x27850,0x3d940,0x279a0,0x3d8d0,0x279c0,0x27830,0x279e0,0x279f0,0x9b90,0x3dc50,0x3dbc0};
 static const BYTE bound[]={0x5f,0xc6,0x46,0x50,1,0x33,0xc0};
 static const BYTE click[]={0x3b,0x46,0x14,0x0f,0x85,0xdd,0,0,0};
 DWORD base=g_fov_base,i,old[20],v[20];BYTE p[9];
 if(g_mi_installed||!g_fov_installed||!g_guide72_installed)return;
 if(!mi_helpers(base)||!guide72_signature(base+0x28465,bound,7)||!guide72_signature(base+0x28624,click,9))goto signature;
 for(i=0;i<20;i++){old[i]=v[i]=base+retail[i];if(host_read(base,0xb0c464+4*i)!=old[i])goto signature;}
 v[2]=(DWORD)(ULONG_PTR)mi_init;v[3]=(DWORD)(ULONG_PTR)mi_press;v[4]=base+0x27860;v[7]=(DWORD)(ULONG_PTR)mi_frame;
 v[10]=base+0x27990;v[12]=base+0x279b0;v[18]=(DWORD)(ULONG_PTR)mi_show;v[19]=(DWORD)(ULONG_PTR)mi_show;
 g_mi_bound_cont=base+0x2846c;g_mi_click_other=base+0x2870a;g_mi_click_done=base+0x2874c;
 if(!guide72_patch(base+0xb0c464,(BYTE*)v,sizeof(v)))goto failed;
 for(i=0;i<9;i++)p[i]=0x90;p[0]=0xe9;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)mi_bound_wrap-(base+0x2846a);
 if(!guide72_patch(base+0x28465,p,7))goto rollback_vtable;
 *(DWORD*)(p+1)=(DWORD)(ULONG_PTR)mi_click_wrap-(base+0x28629);
 if(!guide72_patch(base+0x28624,p,9))goto rollback_bound;
 g_mi_map_ready=mi_map_signatures(base);
 if(!g_mi_map_ready)m109_atomic_line("CI14 map signatures unavailable; map display disabled");
 g_mi_installed=1;m109_atomic_line("MI6 INSTALLED on KBM20: native MATCH INFO diagnostics; chat lives in lobby/game");return;
rollback_bound:
 if(!guide72_patch(base+0x28465,bound,7))m109_atomic_line("MI6 ROLLBACK_FAILED common bind");
rollback_vtable:
 if(!guide72_patch(base+0xb0c464,(BYTE*)old,sizeof(old)))m109_atomic_line("MI6 ROLLBACK_FAILED Party table");
failed: m109_atomic_line("MI6 INSTALL_FAILED patch transaction");return;
signature: m109_atomic_line("MI6 INSTALL_FAILED executable signature; original PARTY unchanged");
}
