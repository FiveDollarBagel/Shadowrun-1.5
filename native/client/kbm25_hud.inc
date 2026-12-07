/* KBM25: HUDWeapon::Render's actual ammo text parameters, unchanged scale.
 * Retail call 91A0D6 uses font index 5 and scale 1. Copy the selected font
 * and colour rather than choosing a substitute family, size or weight.
 */
static DWORD g_k25_ammo_view,g_k25_ammo_font=5,g_k25_ammo_ready,g_k25_hud_installed;
static float g_k25_ammo_scale=1.0f,g_k25_ammo_colour[4];
static DWORD g_k25_edge_pairs;
/* KBM34: sample inside the cap's atlas rectangle, at texel centres.
 * Resolve the live native ShaderBall/BaseTexture using the same checked
 * layouts as chat_live_font.inc. Do not assume retail/HD atlas dimensions.
 * Missing or unexpected resources retain their original UVs. */
static DWORD g_k34_edge_report;
static void k34_cap_uv(DWORD original,float *uv){
 DWORD i,material,entries,t,tw=0,th=0,ok=0,bit;float lo[2],hi[2],inset[2];char line[160],*p;
 for(i=0;i<8;++i)uv[i]=kbm4_float(original+0x60+i*4);
 material=kbm1_resolve(kbm1_u32(original+0x80),0x48);
 if(!material||kbm1_u32(material)!=g_kbm1_base+0xb28654)goto done;
 entries=kbm1_u32(material+0x40);
 if(kbm1_u32(material+0x44)!=1||!guide72_range(entries,24,0))goto done;
 t=kbm1_resolve(kbm1_u32(entries+4),0x70);
 if(!t||kbm1_u32(t)!=g_kbm1_base+0xb28a6c)goto done;
 tw=*(WORD*)KBM5_PTR(t+0x5c);th=*(WORD*)KBM5_PTR(t+0x5e);
 if(!tw||!th)goto done;
 lo[0]=hi[0]=uv[0];lo[1]=hi[1]=uv[1];
 for(i=0;i<8;++i){DWORD axis=i&1;
  if(!kbm4_finite(uv[i])||uv[i]<0||uv[i]>1)goto done;
  if(uv[i]<lo[axis])lo[axis]=uv[i];if(uv[i]>hi[axis])hi[axis]=uv[i];
 }
 inset[0]=0.5f/(float)tw;inset[1]=0.5f/(float)th;
 if(hi[0]-lo[0]<=2*inset[0]||hi[1]-lo[1]<=2*inset[1])goto done;
 for(i=0;i<8;++i){DWORD axis=i&1;
  uv[i]=lo[axis]+inset[axis]+(uv[i]-lo[axis])*(1-2*inset[axis]/(hi[axis]-lo[axis]));
 }
 ok=1;
done:
 bit=ok?1:2;if(!(g_k34_edge_report&bit)){
  g_k34_edge_report|=bit;p=m109_cat(line,"KBM34 CAP_ATLAS");p=fire1_num(p," inset=",ok);
  p=fire1_num(p," width=",tw);p=fire1_num(p," height=",th);*p=0;m109_atomic_line(line);
 }
}
static void __attribute__((thiscall)) k25_ammo(void *view,DWORD font,float *pos,const WORD **text,float *color,DWORD align,float scale){
 DWORD i;
 if(k25_mode()==0&&font==5&&kbm4_finite(scale)&&scale>0&&scale<=4){
  g_k25_ammo_view=(DWORD)(ULONG_PTR)view;g_k25_ammo_font=font;g_k25_ammo_scale=scale;
  for(i=0;i<4;++i)g_k25_ammo_colour[i]=color[i];g_k25_ammo_ready=1;
 }
 ((KBM4_TEXT)(ULONG_PTR)(g_kbm1_base+0x38d000))(view,font,pos,text,color,align,scale);
}
static void k25_hud_label(DWORD view,float x,float y,WORD *label){float pos[2]={x,y};const WORD *s=label;
 if(!g_k25_ammo_ready||g_k25_ammo_view!=view)return;
 ((KBM4_TEXT)(ULONG_PTR)(g_kbm1_base+0x38d000))(KBM5_PTR(view),g_k25_ammo_font,pos,&s,g_k25_ammo_colour,1,g_k25_ammo_scale);
}
/* Reuse the native outer-tab quads that KBM5 cropped away. The right cap is
 * the same native art mirrored, with canonical winding and reversed UVs.
 * This is a fresh retained native command, not a copied texture owner.
 */
static void k25_edges(DWORD view,float *source,float left,float y,float width,float scale){
 DWORD i,j,side,cmd,pool=kbm1_u32(g_kbm1_base+0x1542c18),count=0;float b[4],xy[8],uv[8],capuv[8],rgba[16],h=source[3]-source[1],w=source[2]-source[0];
 for(i=0;i<g_kbm5_count&&count<4;++i){DWORD original=g_kbm5_commands[i];
  if(g_kbm5_roles[i]||!kbm5_bounds(original,b)||!kbm1_u32(original+0x80))continue;
  if(b[2]>source[0]+w*.02f||b[0]<source[0]-w*.75f||b[1]<source[1]-h*.25f||b[3]>source[3]+h*.25f)continue;
  ++count;
  k34_cap_uv(original,capuv);
  for(side=0;side<2;++side){
   for(j=0;j<4;++j){DWORD v=side?(j==0?1:j==1?0:j==2?3:2):j;
    float sx=kbm4_float(original+v*8),sy=kbm4_float(original+v*8+4);
    xy[j*2]=side?left+width-(sx-source[0])*scale:left+(sx-source[0])*scale;
    xy[j*2+1]=y+(sy-source[1])*scale;
    uv[j*2]=capuv[v*2];uv[j*2+1]=capuv[v*2+1];
    for(DWORD c=0;c<4;++c)rgba[j*4+c]=kbm4_float(original+0x20+v*16+c*4);
   }
   cmd=((KBM5_ALLOC_CMD)(ULONG_PTR)(g_kbm1_base+0x2fb5a0))(KBM5_PTR(pool));if(!cmd)continue;
   /* KBM33: preserve the native frame's draw parameter (-1 for retail
    * frame art). Forcing 1 changes how its partially covered edges draw.
    * Only placement/mirroring belongs to the custom bar. */
   ((KBM5_COMMAND)(ULONG_PTR)(g_kbm1_base+0x3899e0))(KBM5_PTR(cmd),xy,rgba,uv,kbm4_float(original+0x90),KBM5_PTR(original+0x80),KBM5_PTR(view));
   ((KBM5_SUBMIT)(ULONG_PTR)g_kbm5_submit)(KBM5_PTR(pool),cmd);
  }
 }
 g_k25_edge_pairs=count;
}
static void k25_hud_install(void){BYTE patch[5];DWORD a=g_kbm1_base+0x51a0d6;static const BYTE sig[]={0xe8,0x25,0x2f,0xe7,0xff};
 if(g_k25_hud_installed)return;
 if(!guide72_signature(a,sig,5))return;
 patch[0]=0xe8;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)k25_ammo-(a+5);
 if(guide72_patch(a,patch,5)){g_k25_hud_installed=1;m109_atomic_line("KBM25 ammo font observer installed; native font slot/scale/colour preserved");}
}
