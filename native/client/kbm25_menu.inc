/* KBM25 native HUD binding extension. Retail map/capture/conflict state machine.
 * Extra actions exist only in the menu draft; never serialize their IDs into
 * the game's action enum. Native Done still saves all ordinary bindings.
 */
typedef DWORD (__thiscall *K25_FIND)(DWORD,DWORD*,DWORD*);
typedef void (__thiscall *K25_ASSIGN)(DWORD,DWORD,DWORD,DWORD);
typedef void (__thiscall *K25_APPEND)(DWORD,const DWORD*);
static DWORD g_k25_menu,g_k25_canvas,g_k25_original_count,g_k25_menu_ready,g_k25_installed;
static DWORD g_k26_menu_user=4,g_k26_category=0xffffffffUL,g_k26_element;
/* Settings use the native menu owner at session +20; +2D0 is the live
 * gameplay controller and can be invalid while on the main menu. */
static DWORD k26_settings_user(void){DWORD s=kbm1_u32(g_kbm1_base+0xe79fd8),u;
 if(!guide72_range(s,0x24,0))return 4;
 u=kbm1_u32(s+0x20);return u<4?u:4;
}
static DWORD k26_settings_mode(DWORD u){return k27_mode_for_user(u);}
/* Retail scene focus passes the focused element's Id to timeline lookup
 * without a null check. Every dynamically created element needs an Id. */
static int k26_identify(DWORD h){WORD id[40];char digits[16];DWORD i=0,j=0;
 const WORD *prefix=L"kbm26_control_";
 while(prefix[i]){id[i]=prefix[i];++i;}u32dec(digits,++g_k26_element);
 while(digits[j])id[i++]=(WORD)digits[j++];id[i]=0;
 return cl_property(h,L"Id","KBM26 native focus Id",0,0,id);
}
static DWORD g_k25_controls[19][3],g_k25_original_rows[18][10];
static DWORD g_k28_scene,g_k28_category_override=0xffffffffUL,g_k28_resumes,g_k28_closed;
static DWORD g_k29_press_logs,g_k29_capture_logs,g_k29_capture_state=0xffffffffUL;
static void k28_visibility(DWORD o);
static int k28_live(DWORD o){DWORD start;
 if(!g_k25_menu_ready||o!=g_k25_menu||!guide72_range(o,0x20c,0)||kbm1_u32(o+4)!=g_k28_scene||!cd_valid(g_k25_canvas))return 0;
 start=kbm1_u32(o+0x1c4);
 return kbm1_u32(o+0x1c8)-start==56*40&&guide72_range(start,56*40,0)&&kbm1_u32(start+18*40)==g_k25_controls[0][1];
}
/* XUI timelines can try to show the old rows after a category change or
 * key-capture cleanup. Suppress only these handles, only on this live HUD tab. */
static void k28_filter(DWORD h,DWORD evt){DWORD i,p,cat;
 if(g_k28_closed||!g_k25_menu_ready||!guide72_range(g_k25_menu,0x20c,0))return;
 cat=g_k28_category_override!=0xffffffffUL?g_k28_category_override:kbm1_u32(g_k25_menu+0x1bc);
 if(cat!=3||kbm1_u32(evt+12)!=4)return;
 for(i=0;i<18;++i)if(h==g_k25_original_rows[i][0]||(h&&h==g_k25_original_rows[i][4]))break;
 if(i==18||!k28_live(g_k25_menu))return;
 p=kbm1_u32(evt+16);if(guide72_range(p,4,1))*(DWORD*)(ULONG_PTR)p=0;
}
static const DWORD k25_order[14]={4,3,2,8,0,1,5,10,9,12,11,6,7,13};
static const DWORD k25_utility[5]={29,90,87,89,88};
static const WORD *k25_utility_names[5]={L"Buy Menu",L"Scoreboard",L"DPad Update",L"DPad Move",L"DPad Backup"};
static DWORD k25_node(DWORD o,DWORD action){DWORD found=0;
 ((K25_FIND)(ULONG_PTR)(g_kbm1_base+0x632c0))(o+0x1d0,&found,&action);
 return found!=kbm1_u32(o+0x1d4)?found:0;
}
static void k25_clear_action(DWORD o,DWORD action){DWORD n=k25_node(o,action);if(n)*(DWORD*)(ULONG_PTR)(n+0x18)=kbm1_u32(n+0x14);}
static void k28_dpad(DWORD o,int defaults){DWORD i,n,b,e,key,owner;
 static const DWORD actions[3]={87,89,88},old[3]={0x46,0x47,0x45};
 for(i=0;i<3;++i){n=k25_node(o,actions[i]);b=n?kbm1_u32(n+0x14):0;e=n?kbm1_u32(n+0x18):0;
  if(!defaults&&e!=b&&!(e==b+4&&kbm1_u32(b)==old[i]))continue;
  key=0x54+i;
  owner=((DWORD (__thiscall*)(DWORD,DWORD))(ULONG_PTR)(g_fov_base+0x63220))(o,key);
  if(!defaults&&owner&&owner!=actions[i])continue;
  k25_clear_action(o,actions[i]);((K25_ASSIGN)(ULONG_PTR)(g_fov_base+0x65650))(o,actions[i],0,key);
 }
}
static void k25_draft(DWORD o,int defaults){DWORD i,j,k;
 k25_load_user(g_k26_menu_user);
 k28_dpad(o,defaults);
 for(i=0;i<K25_COUNT;++i)k25_clear_action(o,K25_ACTION+i);
 /* The old keyboard three-slot and assignment actions are obsolete in PC mode. */
 k25_clear_action(o,65);k25_clear_action(o,66);k25_clear_action(o,67);k25_clear_action(o,79);
 for(i=0;i<K25_COUNT;++i)for(j=0;j<2;++j){k=defaults?k25_defaults[i][j]:g_k25_keys[i][j];
  if(k!=K25_UNBOUND)((K25_ASSIGN)(ULONG_PTR)(g_kbm1_base+0x65650))(o,K25_ACTION+i,j,k);
 }
 *(BYTE*)(ULONG_PTR)(o+0x208)=1;
}
static int k25_scale(DWORD h,float factor){DWORD id=0,v[4];float xyz[3]={factor,factor,1};int r;
 ((CD_VALUE)(ULONG_PTR)(g_fov_base+0x785c4f))(v);
 r=((CD_PROP_ID)(ULONG_PTR)(g_fov_base+0x775693))(h,L"Scale",&id);
 if(r>=0){((void (STDCALL*)(void*,const float*))(ULONG_PTR)(g_fov_base+0x785e16))(v,xyz);
 r=((CD_PROP)(ULONG_PTR)(g_fov_base+0x777cf1))(h,id,0,v);}
 ((CD_VALUE)(ULONG_PTR)(g_fov_base+0x786215))(v);return r>=0;
}
static DWORD k25_make(DWORD parent,int button,float x,float y,float w,const WORD *text){DWORD h=0;
 if(((CD_CREATE)(ULONG_PTR)(g_fov_base+0x77bcff))(button?L"CSRNavButton":L"XuiText",&h)<0||!h)return 0;
 if(!k26_identify(h))goto fail;
 if(button){if(!cl_property(h,L"Visual","KBM25 key button",0,0,L"SR_btn_main_PC"))goto fail;}
 else if(!cd_property(h,L"TextColor",0x785d54,0xffa3a6b1UL)||!cd_property(h,L"PointSize",0x785d38,0x41a00000UL)||!cd_property(h,L"TextStyle",0x785d1c,0x1014))goto fail;
 if(!mi_place(h,x,y,w*2,button?34:40)||!k25_scale(h,0.5f))goto fail;
 if(((CD_TWO)(ULONG_PTR)(g_fov_base+0x781017))(parent,h)<0)goto fail;
 if(((CD_TWO)(ULONG_PTR)(g_fov_base+0x78353d))(h,0)<0)goto fail;
 if(button)host_visible(h,1); /* Enable once: repeated Enable(true) restarts press visuals. */
 else host_text(h,text);
 return h;
fail:if(cd_valid(h))((CD_ONE)(ULONG_PTR)(g_fov_base+0x77bd38))(h);return 0;
}
static int k25_create_menu(DWORD o){DWORD i,j,n,start,row[10],root=0;
 start=kbm1_u32(o+0x1c4);n=(kbm1_u32(o+0x1c8)-start)/40;
 if(n!=18||!guide72_range(start,18*40,0))return 0;
 if(((CD_CREATE)(ULONG_PTR)(g_fov_base+0x77bcff))(L"XuiCanvas",&root)<0||!root)return 0;
 if(!k26_identify(root))goto fail;
 if(!mi_place(root,0,0,1175,660)||((CD_TWO)(ULONG_PTR)(g_fov_base+0x781017))(kbm1_u32(o+4),root)<0)goto fail;
 for(i=0;i<19;++i){float y=150.0f+(float)i*18.0f;const WORD *name=i<14?k25_names[k25_order[i]]:k25_utility_names[i-14];
  g_k25_controls[i][0]=k25_make(root,0,404,y-1,155,name);
  g_k25_controls[i][1]=k25_make(root,1,563,y,180,0);
  g_k25_controls[i][2]=k25_make(root,1,755,y,180,0);
  if(!g_k25_controls[i][0]||!g_k25_controls[i][1]||!g_k25_controls[i][2])goto fail;
 }
 for(i=0;i<18;++i)for(j=0;j<10;++j)g_k25_original_rows[i][j]=kbm1_u32(start+i*40+j*4);
 for(i=0;i<19;++i)for(j=0;j<2;++j){mem_zero(row,sizeof(row));row[0]=g_k25_controls[i][j+1];
  row[4]=g_k25_controls[i][0];row[8]=i<14?K25_ACTION+k25_order[i]:k25_utility[i-14];row[9]=j;
  ((K25_APPEND)(ULONG_PTR)(g_fov_base+0x64b20))(o+0x1c0,row);
 }
 /* Slot/Assign labels cannot be reached by native conflict lookup. */
 start=kbm1_u32(o+0x1c4);for(i=0;i<8;++i)*(DWORD*)(ULONG_PTR)(start+i*40+0x20)=0;
 g_k29_capture_state=0xffffffffUL;g_k25_menu=o;g_k28_scene=kbm1_u32(o+4);g_k25_canvas=root;g_k25_original_count=18;g_k25_menu_ready=1;g_k26_category=0xffffffffUL;
 k25_draft(o,0);host_visible(root,0);
 m109_atomic_line("KBM29 native HUD bindings ready: 13 abilities, equip modifier, 5 HUD actions; native two-column capture/conflicts");return 1;
fail:if(cd_valid(root))((CD_ONE)(ULONG_PTR)(g_fov_base+0x77bd38))(root);m109_atomic_line("KBM25 HUD binding controls unavailable; original menu retained");return 0;
}
static int __thiscall k25_menu_init(DWORD o,DWORD a,DWORD b){int r;
 /* Repeated scene initialization must not append another retail row set,
  * reload the draft, reset the category, or orphan the existing canvas. */
 if(k28_live(o)&&!g_k28_closed&&g_k26_menu_user==k26_settings_user()&&k26_settings_mode(g_k26_menu_user)==0){
  r=((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x281e0))(o,a,b);
  *(BYTE*)(ULONG_PTR)(o+0x208)=1;k28_visibility(o);
  if(++g_k28_resumes<=16)m109_atomic_line("KBM29 Controls resumed: existing rows and unsaved bindings retained");
  return r;
 }
 /* A real exit/reopen (or a changed control mode) starts a fresh draft.
  * Retail's row builder appends, so remove the old vector contents first. */
 if(k28_live(o)){DWORD root=g_k25_canvas;
  g_k25_menu_ready=0;*(DWORD*)(ULONG_PTR)(o+0x1c8)=kbm1_u32(o+0x1c4);
  *(DWORD*)(ULONG_PTR)(o+0x4c)=0;*(DWORD*)(ULONG_PTR)(o+0x1f0)=0;
  ((CD_ONE)(ULONG_PTR)(g_fov_base+0x77bd38))(root);
 }
 g_k28_closed=0;g_k28_category_override=0xffffffffUL;
 g_k25_menu_ready=g_k25_menu=g_k25_canvas=0;g_k26_element=0;
 r=((HOST_EVENT2)(ULONG_PTR)(g_fov_base+0x65f00))(o,a,b);
 g_k26_menu_user=k26_settings_user();
 {DWORD profile=g_k26_menu_user<4?kbm1_u32(g_kbm1_base+0x1553dcc+g_k26_menu_user*4):0;
  char line[160],*p=line;p=m109_cat(p,"KBM29 Controls mode");p=fire1_num(p," user=",g_k26_menu_user);
  p=fire1_num(p," stored_pc=",guide72_range(profile,0xb4,0)?*(BYTE*)(ULONG_PTR)(profile+0xa3):4);
  p=fire1_num(p," resolved_mode=",k26_settings_mode(g_k26_menu_user));*p=0;m109_atomic_line(line);}

 if(r>=0&&k26_settings_mode(g_k26_menu_user)==0)k25_create_menu(o);
 else{char line[128],*p=line;p=m109_cat(p,"KBM29 Controls skipped");p=fire1_num(p," menu_user=",g_k26_menu_user);p=fire1_num(p," mode=",k26_settings_mode(g_k26_menu_user));*p=0;m109_atomic_line(line);}
 return r;
}
static void k28_visibility(DWORD o){DWORD i,j,show;
 if(g_k28_closed||!k28_live(o))return;
 show=kbm1_u32(o+0x1bc)==3;
 /* XuiControl's Enable(true) updates the visual even if already enabled.
  * Keep visibility policy at category transitions; never restart a button's
  * press/release animation while waiting for XUI_NOTIFY_PRESS. */
 if(g_k26_category!=kbm1_u32(o+0x1bc)){char line[112],*p=line;
  host_visible(g_k25_canvas,show); /* Restore the canvas enable state only on tab changes. */
  if(show)for(i=0;i<19;++i)for(j=0;j<3;++j)((GUIDE72_SET_FN)(ULONG_PTR)(g_fov_base+GUIDE72_SHOW_RVA))(g_k25_controls[i][j],1);
  g_k26_category=kbm1_u32(o+0x1bc);
  p=m109_cat(p,"KBM26 Controls tab");p=fire1_num(p," category=",g_k26_category);p=fire1_num(p," ability_rows_visible=",show);*p=0;m109_atomic_line(line);}

 if(show){
  for(i=0;i<18;++i){((GUIDE72_SET_FN)(ULONG_PTR)(g_fov_base+GUIDE72_SHOW_RVA))(g_k25_original_rows[i][0],0);
   if(g_k25_original_rows[i][4])((GUIDE72_SET_FN)(ULONG_PTR)(g_fov_base+GUIDE72_SHOW_RVA))(g_k25_original_rows[i][4],0);}

 }
}
static int __thiscall k25_menu_frame(DWORD o){int r;
 r=((HOST_EVENT0)(ULONG_PTR)(g_fov_base+0x65830))(o);k28_visibility(o);
 if(k28_live(o)&&g_k29_capture_state!=kbm1_u32(o+0x1f0)){
  g_k29_capture_state=kbm1_u32(o+0x1f0);
  if(g_k29_capture_logs++<96){char line[160],*p=line;p=m109_cat(p,"KBM29 CAPTURE");
   p=fire1_num(p," state=",g_k29_capture_state);p=fire1_num(p," action=",kbm1_u32(o+0x1ec));
   p=fire1_num(p," key=",kbm1_u32(o+0x1f4));*p=0;m109_atomic_line(line);}
 }
 return r;
}
static int __thiscall k25_menu_press(DWORD o,DWORD sender,DWORD extra,DWORD handled){int reset,r;DWORD i,previous=g_k28_category_override;
 if(k28_live(o)&&sender&&(sender==kbm1_u32(o+0xc)||sender==kbm1_u32(o+0x17c)))g_k28_closed=1;
 reset=g_k25_menu_ready&&o==g_k25_menu&&sender==kbm1_u32(o+0x178);
 if(k28_live(o))for(i=0;i<4;++i)if(sender==kbm1_u32(o+0x1ac+i*4)){g_k28_category_override=i;break;}
 r=((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x65f90))(o,sender,extra,handled);
 g_k28_category_override=previous;
 if(reset)k25_draft(o,1);k28_visibility(o);
 if(k28_live(o)&&g_k29_press_logs++<64){char line[160],*p=line;DWORD row=0xffffffffUL;
  for(i=0;i<19;++i)if(sender==g_k25_controls[i][1]||sender==g_k25_controls[i][2]){row=i;break;}
  p=m109_cat(p,"KBM29 PRESS");p=fire1_num(p," row=",row);p=fire1_num(p," state=",kbm1_u32(o+0x1f0));
  p=fire1_num(p," action=",kbm1_u32(o+0x1ec));p=fire1_num(p," column=",kbm1_u32(o+0x1fc));*p=0;m109_atomic_line(line);
 }
 return r;
}
static void __thiscall k25_commit(DWORD o){DWORD keys[K25_COUNT][2],nodes[K25_COUNT],ends[K25_COUNT],i,j,n,b,e;
 if(!g_k25_menu_ready||o!=g_k25_menu){((HOST_EVENT0)(ULONG_PTR)(g_fov_base+0x641f0))(o);return;}
 for(i=0;i<K25_COUNT;++i){n=k25_node(o,K25_ACTION+i);nodes[i]=n;b=n?kbm1_u32(n+0x14):0;e=n?kbm1_u32(n+0x18):0;ends[i]=e;
  for(j=0;j<2;++j)keys[i][j]=b&&b+j*4<e?kbm1_u32(b+j*4):K25_UNBOUND;
  if(n)*(DWORD*)(ULONG_PTR)(n+0x18)=b;
 }
 ((HOST_EVENT0)(ULONG_PTR)(g_fov_base+0x641f0))(o);
 for(i=0;i<K25_COUNT;++i){if(nodes[i])*(DWORD*)(ULONG_PTR)(nodes[i]+0x18)=ends[i];for(j=0;j<2;++j)g_k25_keys[i][j]=keys[i][j];}
 g_k25_user=g_k26_menu_user;++g_k25_revision;g_kbm2_armed=0;
 m109_atomic_line(k25_save(keys)?"KBM26 Controls saved; native and ability bindings committed":"KBM26 Controls SAVE_FAILED; current-session bindings applied");
}
static BYTE __stdcall k25_reserved(DWORD key){DWORD o=kbm1_u32(g_fov_base+0xde86c8),a;
 if(g_k25_menu_ready&&o==g_k25_menu){a=kbm1_u32(o+0x1ec);if((a>=K25_ACTION&&a<K25_ACTION+K25_COUNT)||a==87||a==89||a==88)return key==0x5c||key==0x5d;}
 return ((BYTE (__stdcall*)(DWORD))(ULONG_PTR)(g_fov_base+0x5fe80))(key);
}
static void k25_menu_install(void){DWORD i,a,v;BYTE patch[5];
 static const DWORD slots[]={0xb0d8ec,0xb0d8f0,0xb0d92c};
 static const DWORD originals[]={0x65f00,0x65f90,0x65830};
 const void *targets[]={k25_menu_init,k25_menu_press,k25_menu_frame};
 static const BYTE commit[]={0xe8,0x27,0xe2,0xff,0xff},reserved[]={0xe8,0xff,0xa3,0xff,0xff};
 if(g_k25_installed||!g_kbm2_installed||!g_fov_base)return;
 for(i=0;i<3;++i)if(kbm1_u32(g_fov_base+slots[i])!=g_fov_base+originals[i])goto fail;
 if(!guide72_signature(g_fov_base+0x65fc4,commit,5)||!guide72_signature(g_fov_base+0x65a7c,reserved,5))goto fail;
 for(i=0;i<3;++i){v=(DWORD)(ULONG_PTR)targets[i];if(!guide72_patch(g_fov_base+slots[i],(BYTE*)&v,4))goto undo;}
 a=g_fov_base+0x65fc4;patch[0]=0xe8;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)k25_commit-(a+5);if(!guide72_patch(a,patch,5))goto undo;
 a=g_fov_base+0x65a7c;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)k25_reserved-(a+5);if(!guide72_patch(a,patch,5)){guide72_patch(g_fov_base+0x65fc4,commit,5);goto undo;}
 g_k25_installed=1;g_k28_visibility_filter=k28_filter;m109_atomic_line("KBM29 native controls extension installed; native binding buttons; transition-only visibility");return;
undo:for(i=0;i<3;++i){v=g_fov_base+originals[i];guide72_patch(g_fov_base+slots[i],(BYTE*)&v,4);}
fail:m109_atomic_line("KBM26 native controls extension disabled: unsupported signatures");
}
