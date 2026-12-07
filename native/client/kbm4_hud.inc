/* HD58-KBM4: native-art KBM ability bar. Read-only gameplay observer.
 * Hook: retail HUDControl::Render epilogue 00914935. ESI=control.
 * All addresses are RVAs in the exact supplied retail executable.
 * No slot, model, essence, input, D3D, or controller-state writes.
 */
typedef DWORD (__attribute__((thiscall)) *KBM4_GET)(void*,DWORD);
typedef void (__attribute__((thiscall)) *KBM4_ICON)(void*,float*,float*,float*,float*,float*,void*,float);
typedef void (__attribute__((thiscall)) *KBM4_RECT)(void*,float*,float*,float*);
typedef void (__attribute__((thiscall)) *KBM4_TEXT)(void*,DWORD,float*,const WORD**,float*,DWORD,float);
static DWORD g_kbm4_installed,g_kbm4_attempted,g_kbm4_cont;
static DWORD g_kbm4_device_tick,g_kbm4_device_manager,g_kbm4_device_result=4;
static DWORD g_kbm4_device_valid,g_kbm4_frames,g_kbm4_status_tick;
static DWORD g_kbm4_last_gate=0xffffffffUL,g_kbm4_last_owned,g_kbm4_last_equipped,g_kbm4_last_missing;
static DWORD g_kbm4_top=3,g_kbm4_size=6,g_kbm4_labels=1;
typedef struct {DWORD gate,frames,owned,equipped,active,missing,viewport[4],cell[2];} KBM4_STATUS;
static KBM4_STATUS g_kbm4_status;
static DWORD g_kbm4_pending;
/* Grouped in direct-cast key order, then Smoke and native tech-wheel order.
 * category: 0 magic, 1 tech, 2 throwable. key: index into KBM3 config, -1 none. */
typedef struct {DWORD category,id,key;} KBM4_ITEM;
static const KBM4_ITEM kbm4_items[14]={
 {0,2,0},{0,6,1},{0,3,2},{0,5,3},{0,1,4},{0,0,5},{0,4,0xffffffffUL},
 {1,11,0xffffffffUL},{1,15,0xffffffffUL},{1,14,0xffffffffUL},
 {1,19,0xffffffffUL},{1,16,0xffffffffUL},{2,1,6},{2,0,7}};
static float kbm4_float(DWORD p){return *(float*)(ULONG_PTR)p;}
static int kbm4_finite(float f){union{float f;DWORD u;}v;v.f=f;return (v.u&0x7f800000UL)!=0x7f800000UL;}
static DWORD kbm4_bits(float f){union{float f;DWORD u;}v;v.f=f;return v.u;}
/* Native icon dimensions and control scales preserve the game's aspect ratio.
 * Fit one row to 78% of this HUD viewport; no resolution enum assumptions. */
static int kbm4_layout(float *v,float nw,float nh,float *out){
 float w,h,gap,total,scale;
 DWORD i;
 for(i=0;i<4;++i)if(!kbm4_finite(v[i]))return 0;
 if(v[2]<=0.0001f||v[3]<=0.0001f||v[2]>32768.0f||v[3]>32768.0f||
    v[0]<-32768.0f||v[0]>32768.0f||v[1]<-32768.0f||v[1]>32768.0f)return 0;
 if(!kbm4_finite(nw)||!kbm4_finite(nh)||nw<=0.000001f||nh<=0.000001f)return 0;
 h=v[3]*(float)g_kbm4_size*0.01f;w=nw*(h/nh);gap=w*0.14f;
 total=w*14.0f+gap*15.0f; /* two extra gaps separate magic/tech/throwables */
 if(!kbm4_finite(total)||total<=0.0f)return 0;
 if(total>v[2]*0.78f){scale=(v[2]*0.78f)/total;w*=scale;h*=scale;gap*=scale;total*=scale;}
 if(w<v[2]*0.004f||h<v[3]*0.004f)return 0;
 out[0]=v[0]+(v[2]-total)*0.5f;out[1]=v[1]+v[3]*(float)g_kbm4_top*0.01f;
 out[2]=w;out[3]=h;out[4]=gap;return 1;
}
static void kbm4_rect(DWORD view,float x,float y,float w,float h,float *color){
 float pos[2],size[2];pos[0]=x;pos[1]=y;size[0]=w;size[1]=h;
 ((KBM4_RECT)(ULONG_PTR)(g_kbm1_base+0x38bf50))((void*)(ULONG_PTR)view,pos,size,color);
}
/* 78d000 reads the string object's first WORD*; 789be0 copies text into the
 * queued command via 467860. Stack strings are consumed before return. */
static void kbm4_text(DWORD view,float x,float y,WORD *text,float *color){
 float pos[2];const WORD *s=text;pos[0]=x;pos[1]=y;
 ((KBM4_TEXT)(ULONG_PTR)(g_kbm1_base+0x38d000))((void*)(ULONG_PTR)view,0,pos,&s,color,1,0.65f);
}
static DWORD kbm4_decimal(WORD *out,DWORD n){
 DWORD k=0;if(n>=100)n=99;
 if(n>=10)out[k++]=(WORD)('0'+n/10);
 out[k++]=(WORD)('0'+n%10);out[k]=0;return k;
}
static void kbm4_color(DWORD view,DWORD index,float *out,const float *fallback){
 DWORD start=kbm1_u32(view+0x444),end=kbm1_u32(view+0x448),i;
 for(i=0;i<4;++i)out[i]=fallback[i];
 if(index>=256||end<start||end-start>4096||index*16+16>end-start||
    !guide72_range(start+index*16,16,0))return;
 for(i=0;i<4;++i){float f=kbm4_float(start+index*16+i*4);if(!kbm4_finite(f)||f<0.0f||f>1.0f)return;}
 for(i=0;i<4;++i)out[i]=kbm4_float(start+index*16+i*4);
}
static void kbm4_status(KBM4_STATUS *s,DWORD now){
 if(s->gate==g_kbm4_last_gate&&s->owned==g_kbm4_last_owned&&
    s->equipped==g_kbm4_last_equipped&&s->missing==g_kbm4_last_missing&&now-g_kbm4_status_tick<10000)return;
 if(!kbm1_try_lock())return;
 g_kbm4_status=*s;g_kbm4_pending=1;g_kbm1_lock=0;
 g_kbm4_last_gate=s->gate;g_kbm4_last_owned=s->owned;
 g_kbm4_last_equipped=s->equipped;g_kbm4_last_missing=s->missing;g_kbm4_status_tick=now;
}
static void CDECL kbm4_render(DWORD control){
 DWORD view,human,pawn=0,owner=0,manager,now,i,j,model,icon[14],owned[14],active[14],equipped[14],count[14];
 DWORD fonts,fontend,pool,gate;float viewport[4],layout[5],ready[4],dim[4],on[4],bg[4]={0.025f,0.035f,0.04f,0.60f};
 static const float fallback[4]={0.85f,0.9f,0.92f,1.0f},inactive[4]={0.32f,0.35f,0.37f,0.7f},lit[4]={0.50f,0.90f,1.0f,1.0f};
 float x,y,w,h,gap,ox,oy,corners[8],*color;WORD label[8];KBM4_STATUS status;
 if(!g_kbm4_installed||!guide72_range(control,0x17c,0)||kbm1_u32(control)!=g_kbm1_base+0xb5f04c||
    kbm1_u32(control+0xb0)!=0)return; /* one existing control per local HUD */
 now=pGetTickCount();mem_zero(&status,sizeof(status));status.frames=++g_kbm4_frames;
 if(!*(BYTE*)(ULONG_PTR)(control+0x0c)){status.gate=101;goto done;}
 view=kbm1_u32(control+0x18);
 if(!guide72_range(view,0x48c,0)||!*(BYTE*)(ULONG_PTR)(view+0x14)||!*(BYTE*)(ULONG_PTR)(view+0x50)){
  status.gate=102;goto done;
 }
 human=kbm1_resolve(kbm1_u32(view+0x460),0x694);
 gate=kbm2_game_gate(human,&pawn,&owner,0);
 if(gate){status.gate=gate;goto done;}
 if(kbm1_resolve(kbm1_u32(human+0x690),0x48c)!=view){status.gate=103;goto done;}
 manager=kbm1_u32(g_kbm1_base+0xe79680);
 if(!g_kbm4_device_valid||manager!=g_kbm4_device_manager||now-g_kbm4_device_tick>=250){
  g_kbm4_device_result=kbm2_device_gate(manager);g_kbm4_device_manager=manager;
  g_kbm4_device_tick=now;g_kbm4_device_valid=1;
 }
 if(g_kbm4_device_result){status.gate=g_kbm4_device_result;goto done;}
 if(((KBM2_THIS0)(ULONG_PTR)(g_kbm1_base+0x37e2a0))((void*)(ULONG_PTR)human)){status.gate=11;goto done;}
 pool=kbm1_u32(g_kbm1_base+0x1542c18);
 if(!guide72_range(pool,0x28,0)){status.gate=104;goto done;}
 for(i=0;i<4;++i){viewport[i]=kbm4_float(view+0x46c+i*4);status.viewport[i]=kbm4_bits(viewport[i]);}
 if(!kbm4_layout(viewport,kbm4_float(control+0x100)*kbm4_float(control+0x10),
    kbm4_float(control+0x104)*kbm4_float(control+0x14),layout)){status.gate=105;goto done;}
 x=layout[0];y=layout[1];w=layout[2];h=layout[3];gap=layout[4];status.cell[0]=kbm4_bits(w);status.cell[1]=kbm4_bits(h);
 kbm4_color(view,kbm1_u32(control+0xdc),ready,fallback);
 kbm4_color(view,kbm1_u32(control+0xe4),dim,inactive);
 kbm4_color(view,kbm1_u32(control+0xe0),on,lit);
 fonts=kbm1_u32(view+0x88);fontend=kbm1_u32(view+0x8c);
 fonts=g_kbm4_labels&&fontend>fonts&&fontend-fonts<=1024&&guide72_range(fonts,4,0);
 for(i=0;i<14;++i){
  const KBM4_ITEM *item=&kbm4_items[i];
  icon[i]=((KBM4_GET)(ULONG_PTR)(g_kbm1_base+(item->category==0?0x3909c0:item->category==1?0x390980:0x390a00)))((void*)(ULONG_PTR)view,item->id);
  if(!guide72_range(icon[i],0x44,0)||!*(BYTE*)(ULONG_PTR)(icon[i]+0x40)||
     !kbm4_finite(kbm4_float(icon[i]+0x38))||!kbm4_finite(kbm4_float(icon[i]+0x3c))){icon[i]=0;status.missing|=1UL<<i;}
  active[i]=equipped[i]=count[i]=owned[i]=0;
  if(item->category<2){
   model=((KBM4_GET)(ULONG_PTR)(g_kbm1_base+(item->category==0?0x3d5fb0:0x3d5e30)))((void*)(ULONG_PTR)pawn,item->id);
   if(guide72_range(model,0x30,0)){
    owned[i]=1;
    if(item->category==1)active[i]=*(BYTE*)(ULONG_PTR)(model+0x2c)!=0;
    else{DWORD state=kbm1_u32(model+0x28);active[i]=state<=2||state==4;}
   }
  }else{count[i]=((KBM4_GET)(ULONG_PTR)(g_kbm1_base+0x540f80))((void*)(ULONG_PTR)pawn,item->id);if((LONG)count[i]<0)count[i]=0;owned[i]=count[i]>0;}
  for(j=0;j<3;++j)if(kbm1_u32(human+0x338+j*16+(item->category==0?4:item->category==1?0:8))==item->id)equipped[i]=1;
  if(owned[i])status.owned|=1UL<<i;if(active[i])status.active|=1UL<<i;if(equipped[i])status.equipped|=1UL<<i;
 }
 for(i=0;i<14;++i){
  const KBM4_ITEM *item=&kbm4_items[i];
  if(i==7||i==12)x+=gap;
  kbm4_rect(view,x-gap*0.3f,y-gap*0.3f,w+gap*0.6f,h*1.33f+gap*0.6f,bg);
  color=owned[i]?(active[i]?on:ready):dim;
  if(icon[i]){
   ox=kbm4_float(icon[i]+0x38);oy=kbm4_float(icon[i]+0x3c);
   corners[0]=corners[6]=x-ox;corners[2]=corners[4]=x+w-ox;
   corners[1]=corners[3]=y-oy;corners[5]=corners[7]=y+h-oy;
   ((KBM4_ICON)(ULONG_PTR)(g_kbm1_base+0x389d50))((void*)(ULONG_PTR)icon[i],corners,corners+2,corners+4,corners+6,color,(void*)(ULONG_PTR)view,owned[i]?1.0f:0.0f);
  }
  if(equipped[i])kbm4_rect(view,x,y+h*1.29f,w,h*0.035f,on);
  if(fonts){
   if(item->key<8&&g_kbm2_keys[item->key]){label[0]='F';kbm4_decimal(label+1,g_kbm2_keys[item->key]-111);}
   else{label[0]='-';label[1]=0;}
   kbm4_text(view,x+w*0.5f,y+h*1.04f,label,color);
   if(item->category==2){kbm4_decimal(label,count[i]);kbm4_text(view,x+w*0.82f,y+h*0.04f,label,ready);}
  }
  x+=w+gap;
 }
done:
 kbm4_status(&status,now);
}
__declspec(naked) static void kbm4_hud_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push esi
 call kbm4_render
 add esp,4
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 mov ecx,dword ptr [esp+168]
 jmp dword ptr [g_kbm4_cont]
}}
static void kbm4_flush(void){
 KBM4_STATUS s;DWORD i;char line[520],*p;
 if(!g_kbm4_pending||!kbm1_try_lock())return;
 s=g_kbm4_status;g_kbm4_pending=0;g_kbm1_lock=0;
 p=m109_cat(line,"KBM4 HUD");p=fire1_num(p," gate=",s.gate);p=fire1_num(p," frames=",s.frames);
 p=jump1_hexfield(p," owned=",s.owned);p=jump1_hexfield(p," equipped=",s.equipped);
 p=jump1_hexfield(p," active=",s.active);p=jump1_hexfield(p," missing=",s.missing);
 p=m109_cat(p," viewport=");for(i=0;i<4;++i){if(i)p=m109_cat(p,",");p=m109_hex(p,s.viewport[i]);}
 p=m109_cat(p," cell=");p=m109_hex(p,s.cell[0]);p=m109_cat(p,",");p=m109_hex(p,s.cell[1]);*p=0;m109_atomic_line(line);
}
static void kbm4_install(void){
 DWORD base=g_kbm1_base,i;BYTE patch[7];
 /* Independent exact signatures: this build has no speculative hook fallback. */
 static const struct {DWORD rva,len;BYTE bytes[19];} sigs[]={
 {0x514935,7,{0x8b,0x8c,0x24,0xa8,0,0,0}},
 {0x390980,19,{0x83,0xec,0x0c,0x8d,0x44,0x24,0x10,0x50,0x8d,0x54,0x24,0x04,0x52,0x81,0xc1,0x80,0x03,0,0}},
 {0x3909c0,19,{0x83,0xec,0x0c,0x8d,0x44,0x24,0x10,0x50,0x8d,0x54,0x24,0x04,0x52,0x81,0xc1,0xbc,0x03,0,0}},
 {0x390a00,19,{0x83,0xec,0x0c,0x8d,0x44,0x24,0x10,0x50,0x8d,0x54,0x24,0x04,0x52,0x81,0xc1,0xf8,0x03,0,0}},
 {0x3d5e30,19,{0x83,0xec,0x0c,0x8d,0x44,0x24,0x10,0x50,0x8d,0x54,0x24,0x04,0x52,0x81,0xc1,0xb0,0x08,0,0}},
 {0x3d5fb0,19,{0x83,0xec,0x0c,0x8d,0x44,0x24,0x10,0x50,0x8d,0x54,0x24,0x04,0x52,0x81,0xc1,0xec,0x08,0,0}},
 {0x389d50,12,{0x55,0x8b,0xec,0x83,0xe4,0xf0,0x81,0xec,0xa4,0,0,0}},
 {0x38bf50,12,{0x55,0x8b,0xec,0x83,0xe4,0xf0,0x81,0xec,0x88,0,0,0}},
 {0x540f80,10,{0x8b,0x44,0x24,0x04,0x83,0xec,0x08,0x57,0x33,0xff}},
 {0x38d000,12,{0x83,0xec,0x08,0x57,0x8b,0xf9,0x8b,0x8f,0x88,0,0,0}}};
 if(g_kbm4_attempted||!g_kbm2_installed)return;g_kbm4_attempted=1;
 if(!kbm2_read_config("AbilityBar",1)){m109_atomic_line("KBM4 HUD DISABLED by config; KBM3 direct cast retained");return;}
 g_kbm4_top=kbm2_read_config("BarTopPercent",3);g_kbm4_size=kbm2_read_config("BarSizePercent",6);g_kbm4_labels=kbm2_read_config("BarLabels",1)!=0;
 if(g_kbm4_top>25||g_kbm4_size<3||g_kbm4_size>10)goto disabled;
 for(i=0;i<sizeof(sigs)/sizeof(sigs[0]);++i)if(!guide72_signature(base+sigs[i].rva,sigs[i].bytes,sigs[i].len))goto disabled;
 if(kbm1_u32(base+0xb5f088)!=base+0x513d60)goto disabled;
 g_kbm4_cont=base+0x51493c;
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)kbm4_hud_wrap-(base+0x51493a);patch[5]=patch[6]=0x90;
 if(!guide72_patch(base+0x514935,patch,7))goto disabled;
 g_kbm4_installed=1;
 m109_atomic_line("KBM4 HUD INSTALLED native-art 14-icon bar; original slots retained; connected controllers hide bar; equipment expansion pending");return;
disabled:
 m109_atomic_line("KBM4 HUD DISABLED signature/config mismatch; KBM3 direct cast retained");
}
