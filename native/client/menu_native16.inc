/* CI16: native XUI supersampling, as authored in the HD shell skin:
 * double PointSize and local bounds, then Scale=(.5,.5,1). The font family,
 * position, visible bounds, TextStyle, animation and native text remain intact.
 * The supplied HD gateway is byte-identical to retail: it has no HD variant.
 * Only exact supported gateway/Host Options resources are eligible here. */
typedef void (STDCALL *UI16_VECTOR)(void*,const float*);
static int ui16_scale(DWORD h,const float *v){DWORD id=0,value[4];int r;
 ((CD_VALUE)(ULONG_PTR)(g_fov_base+0x785c4f))(value);
 r=((CD_PROP_ID)(ULONG_PTR)(g_fov_base+0x775693))(h,L"Scale",&id);
 if(r>=0){((UI16_VECTOR)(ULONG_PTR)(g_fov_base+0x785e16))(value,v);
  r=((CD_PROP)(ULONG_PTR)(g_fov_base+0x777cf1))(h,id,0,value);}
 ((CD_VALUE)(ULONG_PTR)(g_fov_base+0x786215))(value);return r>=0;
}
static int ui16_sharpen_text(DWORD h,float point,int spacing){
 DWORD d;float w,height,v[3]={0.5f,0.5f,1},one[3]={1,1,1};union{float f;DWORD u;}p;
 if(!h||!cd_valid(h))return 0;
 d=((CD_TWO)(ULONG_PTR)(g_fov_base+0x780311))(h,host_read(g_fov_base,0x15871c4));
 if(!guide72_range(d,0x44,0))return 0;
 /* Native XuiElement data: bounds +0C/+10, scale +38 (B7894xx getters).
  * Only the authored identity transform is changed; repeated visits are inert. */
 if(kbm4_float(d+0x38)==0.5f&&kbm4_float(d+0x3c)==0.5f)return 1;
 if(kbm4_float(d+0x38)!=1||kbm4_float(d+0x3c)!=1||kbm4_float(d+0x40)!=1)return 0;
 w=kbm4_float(d+0xc);height=kbm4_float(d+0x10);
 if(!(w>0&&w<=2048&&height>0&&height<=2048))return 0;
 p.f=point*2;
 if(!cd_property(h,L"PointSize",0x785d38,p.u))return 0;
 if(((MI_BOUNDS)(ULONG_PTR)(g_fov_base+0x783298))(h,w*2,height*2)>=0&&ui16_scale(h,v)&&
    (!spacing||cd_property(h,L"LineSpacingAdjust",0x785d1c,(DWORD)(spacing*2))))return 1;
 p.f=point;cd_property(h,L"PointSize",0x785d38,p.u);
 ((MI_BOUNDS)(ULONG_PTR)(g_fov_base+0x783298))(h,w,height);ui16_scale(h,one);
 if(spacing)cd_property(h,L"LineSpacingAdjust",0x785d1c,(DWORD)spacing);
 return 0;
}
static int ui16_native_text(DWORD o,const WORD*id,float point,int spacing){
 return ui16_sharpen_text(host_bind(o,id),point,spacing);
}
static void ui16_rule_presenter(DWORD control,int edit,int compact){
 typedef int (STDCALL *GetVisual)(DWORD,DWORD*);
 typedef int (STDCALL *FindChild)(DWORD,const WORD*,DWORD*);
 DWORD visual=0,child=0;
 if(control&&((GetVisual)(ULONG_PTR)(g_fov_base+0x782e9b))(control,&visual)>=0&&visual&&
    ((FindChild)(ULONG_PTR)(g_fov_base+0x7813d2))(visual,edit?L"Text":L"XuiTextPresenter1",&child)>=0)
  if(ui16_sharpen_text(child,15,0)){
   /* A compact control uses a 40 pt, half-scale presenter
    * to match the visible 13 pt rule labels. */
   if(compact)cd_property(child,L"PointSize",0x785d38,0x42200000);
   cd_property(child,L"TextColor",0x785d54,0xffc9cfdfUL);
  }
}
static void ui16_native_tick(DWORD o){
 static DWORD owner,root;DWORD v,h;
 if(!o)return;v=host_read(o,0);h=host_read(o,4);
 if(owner==o&&root==h)return;
 if(g_host_ready[1]&&o==g_host_owner&&v==g_fov_base+0xb0d4e4){
  ui16_native_text(o,L"PasswordSettingName",15,0);
  if(rules_bound){
   for(DWORD i=0;i<RULE_COUNT;i++)ui16_rule_presenter(rules_controls[i],i>=RULE_DAMAGE,1);
   ui16_rule_presenter(g_host_create,0,0);
   ui16_rule_presenter(g_host_show,0,0);ui16_rule_presenter(g_host_masked,1,0);ui16_rule_presenter(g_host_plain,1,0);
  }
  ui16_native_text(o,L"PasswordLabel",15,0);ui16_native_text(o,L"HostHelp",rules_bound?13:15,0);
 }else if(g_host_ready[3]&&v==g_fov_base+0xb0d17c){
  static const WORD*names[]={L"txt_Ping",L"txt_Size",L"txt_Map",L"txt_Password",L"txt_dummy1",L"txt_dummy2",L"txt_dummy3"};
  for(DWORD i=0;i<7;i++)ui16_native_text(o,names[i],10,0);
  for(DWORD i=0;i<7;i++){WORD id[]=L"txt_MOTD1";id[8]=(WORD)('1'+i);ui16_native_text(o,id,14,-2);}
  ui16_native_text(o,L"CannotFindMsg",14,-2);
 }else {owner=root=0;return;}
 owner=o;root=h;
}
