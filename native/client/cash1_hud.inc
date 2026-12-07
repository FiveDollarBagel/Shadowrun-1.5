/* CASH2a: personal spendable balance, read-only, below the native weapon box.
 * Retail HUDBuy at RVA 52A74A reads Human +440/+454 (XOR), or the
 * XLive protected buffer +44C/+450 when +444 is set. This is NOT +480
 * (round bonus) or +45C (aggregate earnings).
 * Observe only HUDGameType's four mutually exclusive clock/phase draws;
 * use their exact live HD font, scale and colour; native weapon bounds set position.
 */
static int cash1_protected(DWORD buffer,DWORD offset,DWORD *value);
/* CASH2a: observe the selected weapon box at the native frame draw. */
static DWORD g_cash1_installed,g_cash2_view,g_cash2_owner,g_cash2_native_frame;
static float g_cash2_bounds[2],g_cash2_viewport[4];

static DWORD cash1_owner(DWORD view){DWORD human;
 if(!guide72_range(view,0x484,0)||!*(BYTE*)KBM5_PTR(view+0x14))return 0;
 human=kbm1_resolve(kbm1_u32(view+0x460),0x694);
 if(!kbm1_is_human(human)||kbm1_resolve(kbm1_u32(human+0x690),0x484)!=view)return 0;
 return human;
}
static int cash1_balance(DWORD view,DWORD *value){DWORD human=cash1_owner(view),v;
 if(!human)return 0;
 if(*(BYTE*)KBM5_PTR(human+0x444)){
  if(!cash1_protected(kbm1_u32(human+0x44c),kbm1_u32(human+0x450),&v))return 0;
 }else v=kbm1_u32(human+0x440)^kbm1_u32(human+0x454);
 /* The native update clamps spendable cash to nonnegative signed int. */
 if(v>0x7fffffffUL)return 0;
 *value=v;return 1;
}
/* Keep the old probe entry as a transparent forwarder; no location hook. */
static void __attribute__((thiscall)) cash1_location(void *view,DWORD font,float *pos,const WORD **text,float *colour,DWORD align,float scale){
 ((KBM4_TEXT)(ULONG_PTR)(g_kbm1_base+0x38d000))(view,font,pos,text,colour,align,scale);
}
/* Native HUDWeapon::Render call at 519EC6 uses EBX -> selected box width/height,
 * ESI -> HUDWeapon, and args position/scale/view. Position already subtracts
 * selected box width (519E6F..519E89). Add it back for the right edge, without
 * counting the detached decorative bracket. Bounds use native live HUD scale.
 * This only observes geometry. The frame draw is replayed with all arguments.
 */
static void CDECL cash2_weapon_bounds(DWORD *saved){
 DWORD control=saved[1],box=saved[4],pos=saved[10],scale=saved[11],view=saved[12],human,i;
 float xy[2],vp[4],size[2],factor[2];
 if(!guide72_range(control,0x124,0)||kbm1_u32(control)!=g_kbm1_base+0xb5f0e4||
    kbm1_u32(control+0x18)!=view||!*(BYTE*)KBM5_PTR(control+0xc)||
    !guide72_range(box,8,0)||!guide72_range(pos,8,0)||!guide72_range(scale,8,0))return;
 human=cash1_owner(view);if(!human)return;
 for(i=0;i<4;++i){vp[i]=kbm4_float(view+0x46c+i*4);if(!kbm4_finite(vp[i]))return;}
 if(vp[2]<320||vp[3]<200||vp[2]>32768||vp[3]>32768)return;
 for(i=0;i<2;++i){
  size[i]=kbm4_float(box+i*4);factor[i]=kbm4_float(scale+i*4);xy[i]=kbm4_float(pos+i*4);
  if(!kbm4_finite(size[i])||!kbm4_finite(factor[i])||!kbm4_finite(xy[i])||
     size[i]<=0||factor[i]<=0)return;
  xy[i]+=size[i]*factor[i];
  if(!kbm4_finite(xy[i])||xy[i]<vp[i]||xy[i]>vp[i]+vp[i+2])return;
 }
 for(i=0;i<2;++i)g_cash2_bounds[i]=xy[i];
 for(i=0;i<4;++i)g_cash2_viewport[i]=vp[i];
 g_cash2_owner=kbm1_u32(human+4);g_cash2_view=view;
}
__declspec(naked) static void cash2_weapon_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 call cash2_weapon_bounds
 add esp,4
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jmp dword ptr [g_cash2_native_frame]
}}
static void __attribute__((thiscall)) cash1_timer(void *view,DWORD font,float *pos,const WORD **text,float *colour,DWORD align,float scale){
 DWORD v=(DWORD)(ULONG_PTR)view,cash,human,i,n=0;WORD label[16],digits[10];const WORD *s=label;
 float xy[2],vp[4];
 ((KBM4_TEXT)(ULONG_PTR)(g_kbm1_base+0x38d000))(view,font,pos,text,colour,align,scale);
 if(!cash1_balance(v,&cash)||!kbm4_finite(scale)||scale<=0||scale>4)return;
 human=cash1_owner(v);
 if(g_cash2_view!=v||g_cash2_owner!=kbm1_u32(human+4))return;
 for(i=0;i<4;++i){vp[i]=kbm4_float(v+0x46c+i*4);if(vp[i]!=g_cash2_viewport[i])return;}
 /* Hold the last valid anchor while Smoke temporarily hides the weapon;
  * never reuse it for another player/view or a changed viewport. */
 xy[0]=g_cash2_bounds[0]-vp[3]*(6.0f/1152.0f);xy[1]=g_cash2_bounds[1]+vp[3]*(1.0f/1152.0f);
 do{digits[n++]=(WORD)('0'+cash%10);cash/=10;}while(cash&&n<10);
 label[0]='$';for(i=0;i<n;++i)label[i+1]=digits[n-i-1];label[n+1]=0;
 ((KBM4_TEXT)(ULONG_PTR)(g_kbm1_base+0x38d000))(view,font,xy,&s,colour,1,scale);
}
static void cash1_install(void){
 static const DWORD sites[]={0x504293,0x5043a9,0x5044bc,0x504669,0x519ec6};
 DWORD i,a,done=0;BYTE expected[5],patch[5];
 if(g_cash1_installed||!pVirtualProtect||!g_guide72_flush)return;
 for(i=0;i<5;++i){a=g_kbm1_base+sites[i];expected[0]=0xe8;
  *(DWORD*)(expected+1)=g_kbm1_base+(i==4?0x38ad20:0x38d000)-(a+5);
  if(!guide72_signature(a,expected,5))return;
 }
 g_cash2_native_frame=g_kbm1_base+0x38ad20;
 for(i=0;i<5;++i){a=g_kbm1_base+sites[i];patch[0]=0xe8;
  *(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)(i==4?cash2_weapon_wrap:cash1_timer)-(a+5);
  if(!guide72_patch(a,patch,5))goto rollback;
  ++done;
 }
 g_cash1_installed=1;m109_atomic_line("CASH2a personal cash HUD installed; right-aligned below live weapon box; native timer style; read-only");return;
 rollback:
 while(done){--done;a=g_kbm1_base+sites[done];expected[0]=0xe8;
  *(DWORD*)(expected+1)=g_kbm1_base+(done==4?0x38ad20:0x38d000)-(a+5);
  if(!guide72_patch(a,expected,5))m109_atomic_line("CASH2 rollback warning; restart game");
 }
}
