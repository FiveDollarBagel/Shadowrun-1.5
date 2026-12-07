/* CI9 native font bridge. Preferred-base addresses documented in CI9-DEVELOPMENT.
 * No executable hooks. Resource handles are retained through native Ref<T>.
 * Never write shared Font metrics, glyph tables, textures or render state.
 */
typedef DWORD (__attribute__((thiscall)) *CF_THIS0)(void*);
typedef DWORD (__attribute__((thiscall)) *CF_THIS1)(void*,DWORD);
typedef DWORD (CDECL *CF_LOAD)(const DWORD*,void*);
static DWORD g_cf_font,g_cf_table,g_cf_lookup,g_cf_glyph,g_cf_max,g_cf_count;
static DWORD g_cf_white,g_cf_shader,g_cf_red,g_cf_tick,g_cf_attempt,g_cf_logged;
static float g_cf_ux,g_cf_uy,g_cf_height,g_cf_tw,g_cf_th,g_cf_wrap=560;
static BYTE g_cf_kind[5460];
static void cf_gpu_destroy(void){
 cv_release(g_cf_white);cv_release(g_cf_shader);g_cf_white=g_cf_shader=0;
 /* g_cv_texture is borrowed, not owned. Re-resolve it after every Reset. */
 g_cv_texture=g_cv_device=g_cv_ready=0;
}
static void cv_destroy(void){
 cf_gpu_destroy();
 if(g_cf_font)((CF_THIS0)(ULONG_PTR)(g_fov_base+0x155f))(&g_cf_font);
 g_cf_font=g_cf_table=g_cf_lookup=g_cf_glyph=g_cf_attempt=0;
}
static DWORD cf_open(void){
 DWORD f=0,view,human,start,end,now=pGetTickCount();
 static BYTE error[0x6620];
 static const DWORD event_font_id[2]={0x5ccc2324UL,0x23b65834UL};
 /* Prefer the font reference in the live local HUD, so replacements of the
  * HUD's font list are followed too. Validate both directions of its owner. */
 human=kbm1_resolve(g_kbm1_identity,0x694);
 if(human&&human==g_kbm1_human&&kbm1_is_human(human)){
  view=kbm1_resolve(cd_u32(human,0x690),0x48c);
  if(view&&cd_u32(view,0x460)==g_kbm1_identity){
   start=cd_u32(view,0x88);end=cd_u32(view,0x8c);
   if(end>start&&end-start<=256&&guide72_range(start,4,0))f=kbm1_resolve(cd_u32(start,0),0x250);
  }
 }
 if(!f)f=kbm1_resolve(g_cf_font,0x250);
 if(!f){
  if(g_cf_attempt&&now-g_cf_tick<1000)return 0;
  g_cf_attempt=1;g_cf_tick=now;
  if(!guide72_range(cd_u32(g_fov_base,0xe7795c),0x30,0)||!cd_u32(g_fov_base,0xe77960))return 0;
  /* Exactly the loader used by HUDView's font list, including mod overrides.
   * Its returned pointer is borrowed from the cache; retain before use. */
  ((CF_THIS0)(ULONG_PTR)(g_fov_base+0x85b10))(error);
  f=((CF_LOAD)(ULONG_PTR)(g_fov_base+0x9d0f0))(event_font_id,error);
  ((CF_THIS0)(ULONG_PTR)(g_fov_base+0x85b70))(error);
 }
 if(!guide72_range(f,0x250,0)||cd_u32(f,0)!=g_fov_base+0xb28984)return 0;
 if(cd_u32(f,4)!=g_cf_font)((CF_THIS1)(ULONG_PTR)(g_fov_base+0x7c770))(&g_cf_font,f);
 return kbm1_resolve(g_cf_font,0x250)==f?f:0;
}
static int cf_metrics(DWORD f){
 DWORD t,n,look,glyph;float ux,uy,h;
 g_cf_table=0;
 if(!guide72_range(f,0x250,0)||cd_u32(f,0)!=g_fov_base+0xb28984||!cd_u32(f,0x134))return 0;
 t=cd_u32(f,0x130);if(!guide72_range(t,32,0))return 0;
 n=cd_u32(t,0x18);look=cd_u32(t,0x14);glyph=cd_u32(t,0x1c);
 if(!n||n>8192||!guide72_range(glyph,n*28,0)||!guide72_range(look,((DWORD)*(WORD*)(ULONG_PTR)(t+0x10)+1)*2,0))return 0;
 ux=kbm4_float(f+0x138);uy=kbm4_float(f+0x13c);
 if(!kbm4_finite(ux)||!kbm4_finite(uy)||ux<0.00001f||uy<0.00001f||ux>1||uy>1)return 0;
 h=kbm4_float(t)/uy;if(!kbm4_finite(h)||h<4||h>256)return 0;
 /* 566950 changes normalized metrics with resolution. Dividing by its
  * current units recovers the same native pixel sizes at event scale 1. */
 g_cf_ux=ux;g_cf_uy=uy;g_cf_height=h;g_cf_lookup=look;g_cf_glyph=glyph;
 g_cf_count=n;g_cf_max=*(WORD*)(ULONG_PTR)(t+0x10);g_cf_table=t;return 1;
}
static DWORD cf_texture(DWORD font){
 DWORD material,entries,n,i,t,provider;
 material=kbm1_resolve(cd_u32(font,0xd4),0x48);
 if(!material||cd_u32(material,0)!=g_fov_base+0xb28654)return 0;
 /* 5653C0 -> ShaderBall::GetTextures (55ECC0): +40 entries, +44 count,
  * 24-byte records, texture Ref at +4. Same order, skipping absent entries. */
 entries=cd_u32(material,0x40);n=cd_u32(material,0x44);
 if(!n||n>16||!guide72_range(entries,n*24,0))return 0;
 for(i=0;i<n;i++){
  t=kbm1_resolve(cd_u32(entries,i*24+4),0x70);if(!t)continue;
  if(cd_u32(t,0)!=g_fov_base+0xb28a6c)return 0;
  /* Same provider precedence as BaseTexture::Bind (545AE0). */
  provider=cd_u32(t,0x44);if(!provider)provider=cd_u32(t,0x40);
  if(!guide72_range(provider,8,0)||cd_u32(provider,0)!=g_fov_base+0xbf660c)return 0;
  g_cf_tw=*(WORD*)(ULONG_PTR)(t+0x5c);g_cf_th=*(WORD*)(ULONG_PTR)(t+0x5e);
  if(g_cf_tw<1||g_cf_th<1)return 0;
  return cd_u32(provider,4);
 }
 return 0;
}
static int cv_atlas(DWORD dev){
 DWORD f,texture,desc[8],owner=0,red;struct {int pitch;BYTE *bits;} rect;
 /* ps_2_0: sample native atlas; RGB = vertex tint; A = coverage * vertex A.
  * L8 uses sampled red, alpha formats use sampled alpha. No added shadow. */
 static DWORD shader[]={0xffff0200,0x0200001f,0x80000000,0x900f0000,
  0x0200001f,0x80000000,0xb0030000,0x0200001f,0x90000000,0xa00f0800,
  0x03000042,0x800f0000,0xb0e40000,0xa0e40800,
  0x02000001,0x80070800,0x90e40000,
  0x03000005,0x80080800,0x80000000,0x90ff0000,0x0000ffff};
 if(g_cv_device!=dev)cf_gpu_destroy();
 f=cf_open();if(!f||!cf_metrics(f))return 0;
 texture=cf_texture(f);
 if(!guide72_range(texture,4,0)||!guide72_range(cd_u32(texture,0),22*4,0))return 0;
 if(((CV_2)(ULONG_PTR)cv_method(texture,3))(texture,(DWORD)(ULONG_PTR)&owner)<0||owner!=dev){cv_release(owner);return 0;}cv_release(owner);
 if(((CV_3)(ULONG_PTR)cv_method(texture,17))(texture,0,(DWORD)(ULONG_PTR)desc)<0||!desc[6]||!desc[7])return 0;
 /* Native UVs divide by logical resource dimensions, including streamed mips.
  * Read actual D3DFORMAT only; never replace the game's UV denominator. */
 red=desc[0]==50;
 if(!red&&desc[0]!=21&&desc[0]!=28&&desc[0]!=51&&desc[0]!=0x31545844&&desc[0]!=0x33545844&&desc[0]!=0x35545844)return 0;
 if(g_cf_shader&&g_cf_red!=red){cv_release(g_cf_shader);g_cf_shader=0;}
 if(!g_cf_shader){
  shader[19]=red?0x80000000:0x80ff0000;
  if(((CV_3)(ULONG_PTR)cv_method(dev,106))(dev,(DWORD)(ULONG_PTR)shader,(DWORD)(ULONG_PTR)&g_cf_shader)<0||!g_cf_shader)return 0;
  g_cf_red=red;
 }
 if(!g_cf_white){
  if(((CV_TEXTURE)(ULONG_PTR)cv_method(dev,23))(dev,1,1,1,0,21,1,&g_cf_white,0)<0||!g_cf_white)return 0;
  if(((CV_5)(ULONG_PTR)cv_method(g_cf_white,19))(g_cf_white,0,(DWORD)(ULONG_PTR)&rect,0,0)<0){cv_release(g_cf_white);g_cf_white=0;return 0;}
  if(rect.bits&&rect.pitch>=4)*(DWORD*)rect.bits=0xffffffffUL;
  if(((CV_2)(ULONG_PTR)cv_method(g_cf_white,20))(g_cf_white,0)<0||!rect.bits||rect.pitch<4){cv_release(g_cf_white);g_cf_white=0;return 0;}
 }
 g_cv_texture=texture;g_cv_device=dev;
 if(!g_cf_logged){char line[192],*p=line;
  p=m109_cat(p,"CI9 SHARED_FONT handle=");p=m109_hex(p,g_cf_font);
  p=m109_cat(p," atlas=");p=m109_hex(p,(DWORD)g_cf_tw);*p++='x';p=m109_hex(p,(DWORD)g_cf_th);
  p=m109_cat(p," nativeLinePixels=");p=m109_hex(p,(DWORD)(g_cf_height+0.5f));
  p=m109_cat(p," format=");p=m109_hex(p,desc[0]);*p=0;cl_log(line);g_cf_logged=1;
 }
 return 1;
}
