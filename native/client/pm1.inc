/* PM3 / A2c: retain Player Info and Copy Player ID; temporarily disable
 * legacy Mute until voice support returns. Bots and Call Vote stay native.
 * Account identity is supplied by the A1/A2 Discord login integration. */
typedef struct { DWORD lo,hi,found,connected,team; WORD name[33],race[64]; } PM_PLAYER;
static DWORD g_pm_installed,g_pm_owner,g_pm_root,g_pm_lo,g_pm_hi,g_pm_tick;
static DWORD g_pm_copy_until,g_pm_copy_result,g_pm_caption=0xffffffffUL,g_pm_enabled=2;
static PM_PLAYER g_pm_player;
static WORD g_pm_id[17];
static DWORD g_pm_ping_colour,g_pm_team_colour;
static void pm_refresh(DWORD,int);
static void pm_id(WORD *out,DWORD lo,DWORD hi){static const char hex[]="0123456789ABCDEF";DWORD i;
 for(i=0;i<8;i++){out[i]=hex[(hi>>(28-4*i))&15];out[i+8]=hex[(lo>>(28-4*i))&15];}out[16]=0;
}
static void pm_text(WORD *out,DWORD cap,DWORD ptr){DWORD i;out[0]=0;
 for(i=0;i+1<cap;i++){WORD c;if(ptr>0xfffffffcUL||!guide72_range(ptr,2,0))break;c=*(WORD*)(ULONG_PTR)ptr;ptr+=2;if(!c)break;out[i]=c<32||c==127?' ':c;}out[i]=0;
}
static void pm_race(DWORD user,WORD*out){DWORD mode,list,end,index,race,vt;
 out[0]=0;if(!guide72_range(user,0x1d8,0))return;index=host_read(user,0x1d4);
 mode=host_read(g_fov_base,0xe7905c);if(!guide72_range(mode,0x264,0))return;
 vt=host_read(mode,0);if(vt!=g_fov_base+0xb486b4&&vt!=g_fov_base+0xb489a4&&vt!=g_fov_base+0xb48c84)return;
 list=host_read(mode,0x25c);end=host_read(mode,0x260);
 if(end<list||end-list>64*4||index>=(end-list)/4||!guide72_range(list,end-list,0))return;
 race=host_read(list,index*4);if(!guide72_range(race,0x3c,0))return;
 /* Retail race-menu population 74ACBD: Race+38 is serialized UTF-16 label. */
 pm_text(out,64,host_read(race,0x38)^0xaaaaaaaaUL);
}
static void pm_capture(DWORD lo,DWORD hi,PM_PLAYER *out){DWORD i,owner,col,node,end,user,seen[16];
 BYTE*z=(BYTE*)out;for(i=0;i<sizeof(*out);i++)z[i]=0;out->lo=lo;out->hi=hi;
 ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231550))();
 if(!guide72_range(g_fov_base+0x153e520,0xe2c,0)||host_read(g_fov_base+0x153e520,0x68)!=7)goto done;
 out->connected=1;owner=host_read(g_fov_base+0x153e520,0xe28);
 if(!guide72_range(owner,12,0))goto done;col=host_read(owner,8);
 if(col>0xffffff00UL)goto done;col+=8;if(!guide72_range(col,0xc4,0))goto done;
 end=col+0x60;node=host_read(col,0x54);
 for(i=0;i<16&&node!=end;i++){
  DWORD j;if(!guide72_range(node,0x58,0))goto done;
  for(j=0;j<i;j++)if(seen[j]==node)goto done;seen[i]=node;
  user=host_read(node,0x50);if(!guide72_range(user,0x190,0)||host_read(user,0)!=g_fov_base+0xb3e2d8)goto done;
  if(host_read(user,0xa0)==lo&&host_read(user,0xa4)==hi){
   out->found=1;out->team=host_read(user,0x18c);pm_text(out->name,33,user+0xf4);pm_race(user,out->race);goto done;
  }node=host_read(node,0x54);
 }
done:((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231560))();
}
static int pm_selected(DWORD *lo,DWORD *hi){DWORD a,b;
 if(!guide72_range(g_fov_base+0xcf0370,0x50,0))return 0;
 ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231550))();
 a=host_read(g_fov_base,0xcf03b8);b=host_read(g_fov_base,0xcf03bc);
 ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231560))();
 if(!(a|b)||(a==0xffffffffUL&&b==0xffffffffUL))return 0;*lo=a;*hi=b;return 1;
}
/* All clipboard operations run synchronously on the native UI action thread.
 * Allocate first; ownership passes to Windows only after SetClipboardData. */
typedef DWORD (STDCALL *PM_ONE)(DWORD);
typedef DWORD (STDCALL *PM_TWO)(DWORD,DWORD);
typedef DWORD (STDCALL *PM_ZERO)(void);
static PM_ONE g_pm_open_clip,g_pm_lock,g_pm_unlock,g_pm_free;
static PM_TWO g_pm_alloc,g_pm_set_clip;
static PM_ZERO g_pm_empty_clip,g_pm_close_clip;
static int pm_clipboard(const WORD *text){DWORD block,ptr,i,manager,window;int ok=0;
 if(!g_pm_open_clip||!g_pm_lock||!g_pm_unlock||!g_pm_free||!g_pm_alloc||!g_pm_set_clip||!g_pm_empty_clip||!g_pm_close_clip)return 0;
 /* Same D3D/XUI manager HWND used by the established input foreground gate. */
 manager=host_read(g_fov_base,0xe79680);
 if(!guide72_range(manager,0x94,0)||host_read(manager,0)!=g_fov_base+0xb39fc4||!g_kbm2_foreground)return 0;
 window=host_read(manager,0x50);
 if(!window||(DWORD)(ULONG_PTR)g_kbm2_foreground()!=window)return 0;
 block=g_pm_alloc(0x42,34);if(!block)return 0;
 ptr=g_pm_lock(block);if(!ptr){g_pm_free(block);return 0;}
 for(i=0;i<17;i++)((WORD*)(ULONG_PTR)ptr)[i]=text[i];g_pm_unlock(block);
 if(g_pm_open_clip(window)){
  if(g_pm_empty_clip()&&g_pm_set_clip(13,block)){ok=1;block=0;}
  g_pm_close_clip();
 }if(block)g_pm_free(block);return ok;
}
static int pm_menu(DWORD o){return g_pm_installed&&guide72_range(o,0x168,0)&&host_read(o,0)==g_fov_base+0xb0c66c;}
static void pm_help(DWORD o,const WORD*copy){
 host_text(host_bind(o,L"ViewGamercard"),L"View this player's match information");
 host_text(host_bind(o,L"SubmitPlayerReview"),copy);
}
static void pm_labels(DWORD o){DWORD lo=0,hi=0,mode,status,now=pGetTickCount?pGetTickCount():0;PM_PLAYER p;int label_result,copy_result;
 if(!pm_menu(o))return;
 /* Native initialization/state refresh can enable Mute again. Apply after
  * the native callback, including when no selected player can be resolved. */
 if(host_read(o,0x84))((GUIDE72_SET_FN)(ULONG_PTR)(g_fov_base+GUIDE72_ENABLE_RVA))(host_read(o,0x84),0);
 mode=host_read(o,0x158);if(mode<5||mode>7)return;
 if(g_pm_owner!=o||g_pm_root!=host_read(o,4)){g_pm_owner=o;g_pm_root=host_read(o,4);g_pm_lo=g_pm_hi=0;g_pm_copy_until=0;g_pm_caption=0xffffffffUL;g_pm_enabled=2;}
 if(!pm_selected(&lo,&hi))return;
 if(lo!=g_pm_lo||hi!=g_pm_hi){g_pm_lo=lo;g_pm_hi=hi;g_pm_copy_until=0;g_pm_caption=0xffffffffUL;g_pm_enabled=2;}
 pm_capture(lo,hi,&p);
 status=g_pm_copy_until&&(int)(g_pm_copy_until-now)>0?(g_pm_copy_result?1:2):0;
 if(status!=g_pm_caption){
  label_result=host_caption(host_read(o,0x7c),L"Player Info");
  copy_result=host_caption(host_read(o,0x80),status==1?L"Player ID Copied":status==2?L"Copy Failed - Retry":L"Copy Player ID");
  pm_help(o,status==1?L"Player ID copied to clipboard":status==2?L"Could not copy. Please try again.":L"Copy this player's ID to clipboard");
  if(label_result>=0&&copy_result>=0)g_pm_caption=status;
 }
 /* Do not repeatedly Enable(true): XUI restarts the pressed visual even
  * when the value is unchanged. This matters for mouse-up/controller A. */
 if(g_pm_enabled!=p.found){
  ((GUIDE72_SET_FN)(ULONG_PTR)(g_fov_base+GUIDE72_ENABLE_RVA))(host_read(o,0x7c),p.found);
  ((GUIDE72_SET_FN)(ULONG_PTR)(g_fov_base+GUIDE72_ENABLE_RVA))(host_read(o,0x80),p.found);
  g_pm_enabled=p.found;
 }
}
static int __thiscall pm_init(DWORD o,DWORD a,DWORD b){int r=((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x46e60))(o,a,b);if(r>=0){g_pm_owner=0;pm_labels(o);}return r;}
static void __thiscall pm_tick(DWORD o){((HOST_EVENT0)(ULONG_PTR)(g_fov_base+0x46390))(o);pm_labels(o);}
static int __thiscall pm_press(DWORD o,DWORD sender,DWORD extra,DWORD handled){DWORD lo,hi;PM_PLAYER p;int r;
 /* Consume even a queued/controller activation of the disabled control.
  * Never dispatch legacy action 0x21 through the retail GFWL handler. */
 if(pm_menu(o)&&sender&&sender==host_read(o,0x84)){
  if(handled&&guide72_range(handled,4,1))*(DWORD*)(ULONG_PTR)handled=1;
  m109_atomic_line("PM3 legacy Mute activation blocked");return 0;
 }
 if(!pm_menu(o)||!sender||(sender!=host_read(o,0x7c)&&sender!=host_read(o,0x80)))return ((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x45b90))(o,sender,extra,handled);
 if(handled&&guide72_range(handled,4,1))*(DWORD*)(ULONG_PTR)handled=1;
 if(host_read(o,0x158)<5||host_read(o,0x158)>7||!pm_selected(&lo,&hi))return 0;
 pm_capture(lo,hi,&p);if(!p.found){pm_labels(o);return 0;}
 if(sender==host_read(o,0x80)){
  WORD id[17];pm_id(id,lo,hi);g_pm_copy_result=pm_clipboard(id);g_pm_copy_until=(pGetTickCount?pGetTickCount():0)+2200;
  m109_atomic_line(g_pm_copy_result?"PM2 player ID copied":"PM2 clipboard unavailable");pm_labels(o);return 0;
 }
 if(!g_mi_installed)return 0;
 g_pm_player=p;pm_id(g_pm_id,lo,hi);g_pm_profile=1;g_pm_tick=0;
 r=((MENU_OPEN_FN)(ULONG_PTR)(g_fov_base+0x21910))(host_read(o,0x2c),host_read(o,0x30),1);
 if(r<0){g_pm_profile=0;m109_atomic_line("PM2 Player Info native scene open failed");}
 else {if(g_mi_owner==host_read(g_fov_base,0xde4a44)&&guide72_range(g_mi_owner,0x54,0)&&host_read(g_mi_owner,0)==g_fov_base+0xb0c464){host_caption(host_bind(g_mi_owner,L"frame_header_text"),L"PLAYER INFO");pm_refresh(g_mi_owner,1);}m109_atomic_line("PM2 Player Info opened");}
 return 0;
}
static void pm_refresh(DWORD o,int force){PM_PLAYER p;WORD info[1024],unused[1];HM1_SAMPLE host,row;DWORD now=pGetTickCount?pGetTickCount():0,ms=0,route=0;int self,measured=0;
 if(!g_pm_profile||o!=g_mi_owner||!g_mi_info)return;
 if(!force&&pGetTickCount&&(DWORD)(now-g_pm_tick)<1000)return;g_pm_tick=now;
 pm_capture(g_pm_player.lo,g_pm_player.hi,&p);if(p.found)g_pm_player=p;
 info[0]=unused[0]=0;mi_add(info,1024,g_pm_player.name[0]?g_pm_player.name:L"Player");mi_add(info,1024,L"\r\n");
 self=g_pm_player.lo==local_instance_tag()&&g_pm_player.hi==0x53485255UL;
 mi_add(info,1024,!p.connected?L"Match ended":!p.found?L"Player has left the match":self?L"You":L"In this match");
 mi_add(info,1024,L"\r\n");mi_add(info,1024,p.found?(p.team==0?L"RNA Corp":p.team==1?L"Lineage":L"Unassigned"):L"Not available");
 mi_add(info,1024,L"\r\n");mi_add(info,1024,p.found?(p.race[0]?p.race:L"Not selected"):L"Not available");
 g_pm_team_colour=p.found?(p.team==0?0xff828cb4UL:p.team==1?0xff9a543dUL:0xffb7c2d0UL):0xff87919eUL;
 hm1_capture(&host);mem_zero(&row,sizeof(row));
 if(p.found){hm1_row(p.lo,p.hi,&host,&row);ms=row.ms;measured=row.measured;route=row.route;}
 g_pm_ping_colour=mi_ping_colour(measured,ms);mi_add(info,1024,L"\r\n");
 if(!p.found)mi_add(info,1024,L"Not available");else if(measured){mi_number(info,1024,ms);mi_add(info,1024,L" ms");}else mi_add(info,1024,L"Not measured");
 mi_add(info,1024,L"\r\n");mi_add(info,1024,!p.found?L"Not available":row.is_host?L"Host":route==3?L"LAN direct":route==2?L"Relay":route==1?L"Direct":L"Unknown");
 mi_add(info,1024,L"\r\n");mi_add(info,1024,g_pm_id);
 mi_add(info,1024,L"\r\n");mi_add(info,1024,L"Ping and connection are to the match host.");
 mi_update(g_mi_info,g_mi_info_text,info);mi_update(g_mi_roster,g_mi_roster_text,unused);mi_update(g_mi_lineage,g_mi_lineage_text,unused);
}
#include "pm1_signatures.inc"
static void pm_install(void){DWORD base=g_fov_base,i,j,original[20],patched[20];BYTE bytes[32];HMODULE k,u;
 if(g_pm_installed||!g_mi_installed)return;
 for(i=0;i<sizeof(pm_signatures)/sizeof(pm_signatures[0]);i++){
  for(j=0;j<pm_signatures[i].size;j++)bytes[j]=pm_signatures[i].bytes[j];
  for(j=0;j+4<=pm_signatures[i].size;j++)if(pm_signatures[i].relocations&(1UL<<j))*(DWORD*)(bytes+j)+=base-0x400000;
  if(!guide72_signature(base+pm_signatures[i].rva,bytes,pm_signatures[i].size))goto refused;
 }
 for(i=0;i<20;i++){original[i]=patched[i]=base+pm_native_vtable[i];if(host_read(base,0xb0c66c+i*4)!=original[i])goto refused;}
 patched[2]=(DWORD)(ULONG_PTR)pm_init;patched[3]=(DWORD)(ULONG_PTR)pm_press;patched[18]=(DWORD)(ULONG_PTR)pm_tick;
 if(!guide72_patch(base+0xb0c66c,(BYTE*)patched,sizeof(patched)))goto refused;
 k=find_module("kernel32.dll");u=find_module("user32.dll");
 if(k&&u&&pGetProcAddress){
  g_pm_alloc=(PM_TWO)pGetProcAddress(k,"GlobalAlloc");g_pm_lock=(PM_ONE)pGetProcAddress(k,"GlobalLock");g_pm_unlock=(PM_ONE)pGetProcAddress(k,"GlobalUnlock");g_pm_free=(PM_ONE)pGetProcAddress(k,"GlobalFree");
  g_pm_open_clip=(PM_ONE)pGetProcAddress(u,"OpenClipboard");g_pm_empty_clip=(PM_ZERO)pGetProcAddress(u,"EmptyClipboard");g_pm_set_clip=(PM_TWO)pGetProcAddress(u,"SetClipboardData");g_pm_close_clip=(PM_ZERO)pGetProcAddress(u,"CloseClipboard");
 }
 g_pm_installed=1;m109_atomic_line("PM3 INSTALLED on A2b: Player Info + Copy Player ID; Mute disabled; native bots/vote retained");return;
refused:m109_atomic_line("PM2 refused: unsupported native player menu signature");
}
