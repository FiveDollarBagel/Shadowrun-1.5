/* HD58: native D3D9-only pixel shader overrides, no cloned COM vtables.
 * Derived from HD55 stable gameplay; changes only HD57's graphics interception.
 * Patch only the CreateDevice and CreatePixelShader slots on native COM tables.
 * This leaves all original virtual methods (including unknown extensions) intact.
 * No DXVK/proxy interception, no per-frame shader hook, fail closed if unsafe.
 */
typedef LONG (STDCALL *H56_CREATE_DEVICE)(void*,UINT,DWORD,void*,DWORD,void*,void**);
typedef LONG (STDCALL *H56_CREATE_PS)(void*,const DWORD*,void**);
typedef void* (STDCALL *H56_D3D_CREATE9)(UINT);
typedef DWORD (STDCALL *H56_GETMODULEFILENAME)(HMODULE,char*,DWORD);
typedef LONG (STDCALL *H56_ASSEMBLE)(const char*,UINT,void*,void*,DWORD,void**,void**);
typedef DWORD (STDCALL *H56_BUFFER_RELEASE)(void*);
typedef void* (STDCALL *H56_BUFFER_POINTER)(void*);
static H56_D3D_CREATE9 h56_original_create9;
static H56_CREATE_DEVICE h56_original_create_device;
static H56_CREATE_PS h56_original_create_ps;
static H56_ASSEMBLE h56_assemble;
/* In HD56/57, *per-object cloned* function tables caused a repeated EIP=1
 * startup crash. Avoid replacing any object vtable pointer in HD58.
 * Only patch a single pointer in the genuine system D3D9 vtable in place. */
static void** h58_d3d_orig_table;
static void** h58_device_orig_table;
static DWORD h58_create9_count,h58_create_device_count,h58_vtable_fail;
static DWORD h56_installed,h56_d3d_hooked,h56_dev_hooked,h56_shader_calls,h56_overrides;
static DWORD h56_seen[320];static DWORD h56_seen_len[320];static DWORD h56_seen_total;
static DWORD h56_flush_pos,h56_flush_frames;
static DWORD h56_match[3],h56_compile_failure[3];
static int h56_has_native_name(const char* path){
 const char* endings[]={"\\system32\\d3d9.dll","\\syswow64\\d3d9.dll"};
 DWORD n=slen(path), i,j,k;
 for(k=0;k<2;k++){const char* end=endings[k];DWORD m=slen(end);if(n<m)continue;
   for(i=n-m,j=0;j<m;i++,j++){
     char a=path[i],b=end[j];if(a>='A'&&a<='Z')a=(char)(a+32);
     if(a!=b)break;
   }
   if(j==m)return 1;
 }
 return 0;
}
static DWORD h56_crc32(const BYTE* p,DWORD bytes){
 DWORD c=0xFFFFFFFFUL,i,j;
 for(i=0;i<bytes;i++){c^=p[i];for(j=0;j<8;j++)c=(c>>1)^((c&1)?0xEDB88320UL:0);}
 return c^0xFFFFFFFFUL;
}
/* The D3D9 shader token stream terminates at D3DSIO_END, 0x0000FFFF. */
static DWORD h56_words(const DWORD* p){
 DWORD i; if(!p || ((p[0]>>16)!=0xFFFFUL))return 0; /* pixel shader 0xFFFF03xx */
 for(i=1;i<8192;i++)if(p[i]==0x0000FFFFUL)return i+1;
 return 0;
}
static void h56_note(DWORD crc,DWORD words){
 DWORD i;if(h56_seen_total>=320)return;
 for(i=0;i<h56_seen_total;i++)if(h56_seen[i]==crc)return;
 i=h56_seen_total++;h56_seen[i]=crc;h56_seen_len[i]=words;
}
static const char* h56_source(DWORD idx);
static int h56_override_shader(void* dev,DWORD idx,void** out){
 void* buf=0,*errs=0;LONG hr;void** table;void* words;H56_BUFFER_POINTER getbuf;H56_BUFFER_RELEASE release;
 const char* src=h56_source(idx);
 if(!h56_assemble){
  HMODULE dx=find_module("d3dx9_43.dll");
  if(!dx && pLoadLibraryA)dx=pLoadLibraryA("d3dx9_43.dll");
  if(dx&&pGetProcAddress)h56_assemble=(H56_ASSEMBLE)pGetProcAddress(dx,"D3DXAssembleShader");
 }
 if(!h56_assemble||!src){h56_compile_failure[idx]++;return 0;}
 hr=h56_assemble(src,slen(src),0,0,0,&buf,&errs);
 if(errs){table=*(void***)errs;if(table&&table[2])((H56_BUFFER_RELEASE)table[2])(errs);}
 if(hr<0||!buf){h56_compile_failure[idx]++;return 0;}
 table=*(void***)buf;
 getbuf=table?(H56_BUFFER_POINTER)table[3]:0;
 release=table?(H56_BUFFER_RELEASE)table[2]:0;
 words=getbuf?getbuf(buf):0;
 if(!words){if(release)release(buf);h56_compile_failure[idx]++;return 0;}
 hr=h56_original_create_ps(dev,(const DWORD*)words,out);
 if(release)release(buf);
 if(hr>=0){h56_overrides++;return 1;}
 h56_compile_failure[idx]++;return 0;
}
static LONG STDCALL h56_create_ps(void* dev,const DWORD* bytes,void** out){
 DWORD words,crc,crc_noend,crc_nover,crc_payload,i;LONG hr;
 if(!h56_original_create_ps)return (LONG)0x8876086CUL;
 h56_shader_calls++;
 words=h56_words(bytes);
 if(words){
  crc=h56_crc32((const BYTE*)bytes,words*4);
  crc_noend=h56_crc32((const BYTE*)bytes,(words-1)*4);
  crc_nover=h56_crc32((const BYTE*)(bytes+1),(words-1)*4);
  crc_payload=words>2?h56_crc32((const BYTE*)(bytes+1),(words-2)*4):0;
  h56_note(crc,words);
  /* The legacy Helix filenames use CRC32; check whether END is included. */
  for(i=0;i<3;i++){
   DWORD target= i==0?0x74D0FB31UL:i==1?0xA0F68AAEUL:0x6E7ACBE0UL;
   if(target==crc||target==crc_noend||target==crc_nover||target==crc_payload){h56_match[i]++;
    if(h56_override_shader(dev,i,out))return 0; /* D3D_OK */
   }
  }
 }
 hr=h56_original_create_ps(dev,bytes,out);
 return hr;
}
/* Patch one native D3D9 shared COM method with VirtualProtect, never swap
 * the object's own vtable pointer. Each table family is intercepted at most
 * once; unexpected families remain original rather than sharing the wrong
 * original function pointer. All replacements are 32-bit aligned stores. */
static int h58_patch_entry(void** orig,DWORD idx,void* replacement,void** original){
 DWORD old=0,tmp=0;void* old_target;
 if(!orig||!replacement||!original||!pVirtualProtect)return 0;
 if(!guide72_range((DWORD)(ULONG_PTR)&orig[idx],sizeof(void*),0))return 0;
 old_target=orig[idx];
 if(!old_target||(DWORD)(ULONG_PTR)old_target<0x10000UL||old_target==replacement)return 0;
 if(!pVirtualProtect(&orig[idx],sizeof(void*),0x40UL,&old))return 0;
 if(orig[idx]!=old_target){pVirtualProtect(&orig[idx],sizeof(void*),old,&tmp);return 0;}
 *original=old_target;
 orig[idx]=replacement;
 pVirtualProtect(&orig[idx],sizeof(void*),old,&tmp);
 return 1;
}
static void h56_hook_device(void* device){
 void** orig;
 if(!device)return;
 orig=*(void***)device;
 if(!orig)return;
 if(orig==h58_device_orig_table&&orig[106]==(void*)h56_create_ps)return;
 if(h56_dev_hooked){h58_vtable_fail++;return;}
 if(!guide72_range((DWORD)(ULONG_PTR)orig,107*sizeof(void*),0)){h58_vtable_fail++;return;}
 if(!h58_patch_entry(orig,106,(void*)h56_create_ps,(void**)&h56_original_create_ps)){
  h58_vtable_fail++;return;
 }
 h58_device_orig_table=orig;
 h56_dev_hooked++;
 append_line("HD58 DEVICE_PIXEL_SHADER_METHOD_PATCHED index=106 in native COM table");
}
static LONG STDCALL h56_create_device(void* d3d,UINT adapter,DWORD device_type,void* hwnd,DWORD behavior,void* pp,void** out){
 LONG hr;
 h58_create_device_count++;
 if(h58_create_device_count<=2)append_line("HD58 CREATE_DEVICE_ENTER");
 hr=h56_original_create_device?h56_original_create_device(d3d,adapter,device_type,hwnd,behavior,pp,out):(LONG)0x8876086CUL;
 if(hr>=0&&out&&*out)h56_hook_device(*out);
 if(h58_create_device_count<=4){
  char line[160],*q=line;
  q=m109_cat(q,"HD58 CREATE_DEVICE hr=");q=m109_hex(q,(DWORD)hr);
  q=m109_cat(q," has_dev=");q=m109_hex(q,(out&&*out)?1UL:0UL);
  q=m109_cat(q," hook_count=");q=m109_hex(q,h56_dev_hooked);
  *q=0;append_line(line);
 }
 return hr;
}
static void* STDCALL h56_direct3dcreate9(UINT version){
 void* obj;void** orig;
 h58_create9_count++;
 if(h58_create9_count<=2)append_line("HD58 CREATE9_ENTER");
 obj=h56_original_create9?h56_original_create9(version):0;
 if(!obj){if(h58_create9_count<=2)append_line("HD58 CREATE9_NULL");return obj;}
 if(h58_create9_count<=2)append_line("HD58 CREATE9_RETURNED_OBJECT");
 orig=*(void***)obj;
 if(!orig)return obj;
 if(orig==h58_d3d_orig_table&&orig[16]==(void*)h56_create_device)return obj;
 if(h56_d3d_hooked){h58_vtable_fail++;return obj;}
 if(!guide72_range((DWORD)(ULONG_PTR)orig,17*sizeof(void*),0)){
  h58_vtable_fail++;return obj;
 }
 if(!h58_patch_entry(orig,16,(void*)h56_create_device,(void**)&h56_original_create_device)){
  h58_vtable_fail++;return obj;
 }
 h58_d3d_orig_table=orig;
 h56_d3d_hooked++;
 append_line("HD58 D3D_CREATE_DEVICE_METHOD_PATCHED index=16 in native COM table");
 return obj;
}
static void h56_install(void){
 BYTE* exe=(BYTE*)find_module("Shadowrun.exe");
 HMODULE d3d=find_module("d3d9.dll"),k=find_module("kernel32.dll");
 H56_GETMODULEFILENAME getpath;
 char path[512]={0};DWORD* slot;DWORD orig=0;
 if(h56_installed||!exe||!d3d||!k||!pGetProcAddress)return;
 getpath=(H56_GETMODULEFILENAME)pGetProcAddress(k,"GetModuleFileNameA");
 if(!getpath||!getpath(d3d,path,sizeof(path)))return;
 /* Only the Windows OS native D3D9 DLL. No change to DXVK/proxy route. */
 if(!h56_has_native_name(path))return;
 slot=(DWORD*)(exe+0x0158BAA8UL);
 if(!guide72_range((DWORD)(ULONG_PTR)slot,4,0))return;
 if(ct_patch_iat(slot,(void*)h56_direct3dcreate9,&orig)){
  h56_original_create9=(H56_D3D_CREATE9)(ULONG_PTR)orig;
  h56_installed=1;
  append_line("HD58 NATIVE_PINK installed; in-place native D3D9 method hooks; DXVK untouched");
 }
}
static void h56_flush(void){
 char buf[440],*q;DWORD j,limit=h56_seen_total,upper;
 if(!h56_installed)return;
 /* At most one disk write each 120 render frames, in a single bounded line. */
 if(++h56_flush_frames%120UL)return;
 if(h56_flush_pos<limit){
  q=buf;q=m109_cat(q,"HD58 PS_CRC_BATCH ");
  upper=h56_flush_pos+12;if(upper>limit)upper=limit;
  for(j=h56_flush_pos;j<upper;j++){
   q=m109_hex(q,h56_seen[j]);q=m109_cat(q,":");q=m109_hex(q,h56_seen_len[j]);
   q=m109_cat(q," ");
  }
  *q=0;m109_atomic_line(buf);h56_flush_pos=upper;
 }
 if(h56_match[0]+h56_match[1]+h56_match[2]){
  q=buf;q=m109_cat(q,"HD58 PINK_MATCH A/B/C=");q=m109_hex(q,h56_match[0]);q=m109_cat(q,"/");
  q=m109_hex(q,h56_match[1]);q=m109_cat(q,"/");q=m109_hex(q,h56_match[2]);
  q=m109_cat(q," overrides=");q=m109_hex(q,h56_overrides);
  q=m109_cat(q," failure_A/B/C=");q=m109_hex(q,h56_compile_failure[0]);q=m109_cat(q,"/");
  q=m109_hex(q,h56_compile_failure[1]);q=m109_cat(q,"/");q=m109_hex(q,h56_compile_failure[2]);
  *q=0;m109_atomic_line(buf);
  h56_match[0]=h56_match[1]=h56_match[2]=0;
 }
}
static const char h56_shader_0[]=
"//\n"
"// Generated by Microsoft (R) D3DX9 Shader Compiler \n"
"    ps_3_0\n"
"\n"
"// approximately 8 instruction slots used"
;
static const char h56_shader_1[]=
"//\n"
"// Generated by Microsoft (R) D3DX9 Shader Compiler 9.15.779.0000\n"
"//\n"
"// Parameters:\n"
"//\n"
"//   sampler2D LuminanceSampler;\n"
"//   float4 offset;\n"
"//\n"
"//\n"
"// Registers:\n"
"//\n"
"//   Name             Reg   Size\n"
"//   ---------------- ----- ----\n"
"//   offset           c5       1\n"
"//   LuminanceSampler s0       1\n"
"//\n"
"//\n"
"// Default values:\n"
"//\n"
"//   offset\n"
"//     c5   = { 0, 0, 0, 0 };\n"
"//\n"
"\n"
"    ps_3_0\n"
"    def c0, 0, 0, 0, 0\n"
"    dcl_texcoord v0.xy\n"
"    dcl_texcoord1 v1.xyz\n"
"    dcl_2d s0\n"
"    frc r0.xyz, v1\n"
"    add r0.xyz, r0, c0.x\n"
"    cmp r0.xyz, r0, c0.y, c0.z\n"
"    mul r0.w, r0.y, r0.x\n"
"    mul r3.w, r0.z, r0.w\n"
"    mad r0.xy, r0.x, c5, v0\n"
"    texld r2, r0, s0\n"
"    texld r1, v0, s0\n"
"    add r0, -r2, r1\n"
"    mul r0, r3.w, r0\n"
"    cmp oC0, -r0, r1, r2\n"
"\n"
"// approximately 11 instruction slots used (2 texture, 9 arithmetic)\n"
;
static const char h56_shader_2[]=
"//\n"
"// Generated by Microsoft (R) D3DX9 Shader Compiler 9.15.779.0000\n"
"//\n"
"// Parameters:\n"
"//\n"
"//   sampler2D LuminanceSampler;\n"
"//   float4 auto_exposure_ranges;\n"
"//   float2 auto_exposure_scales;\n"
"//   float3 tonemap_bloom_contrast;\n"
"//   float3 tonemap_bloom_gain;\n"
"//   float3 tonemap_bloom_gain_inc;\n"
"//   float3 tonemap_film_grain_gain;\n"
"//   float3 tonemap_gain[3];\n"
"//   float3 tonemap_midtone_push[3];\n"
"//   float3 tonemap_pedestal[3];\n"
"//   float3 tonemap_saturation;\n"
"//\n"
"//\n"
"// Registers:\n"
"//\n"
"//   Name                    Reg   Size\n"
"//   ----------------------- ----- ----\n"
"//   auto_exposure_ranges    c2       1\n"
"//   auto_exposure_scales    c4       1\n"
"//   tonemap_saturation      c10      1\n"
"//   tonemap_midtone_push    c11      3\n"
"//   tonemap_gain            c14      3\n"
"//   tonemap_pedestal        c17      3\n"
"//   tonemap_bloom_contrast  c20      1\n"
"//   tonemap_bloom_gain      c21      1\n"
"//   tonemap_bloom_gain_inc  c22      1\n"
"//   tonemap_film_grain_gain c23      1\n"
"//   LuminanceSampler        s0       1\n"
"//\n"
"//\n"
"// Default values:\n"
"//\n"
"//   auto_exposure_ranges\n"
"//     c2   = { 0, 0, 0, 0 };\n"
"//\n"
"//   auto_exposure_scales\n"
"//     c4   = { 0, 0, 0, 0 };\n"
"//\n"
"//   tonemap_saturation\n"
"//     c10  = { 0, 0, 0, 0 };\n"
"//\n"
"//   tonemap_midtone_push\n"
"//     c11  = { 0, 0, 0, 0 };\n"
"//     c12  = { 0, 0, 0, 0 };\n"
"//     c13  = { 0, 0, 0, 0 };\n"
"//\n"
"//   tonemap_gain\n"
"//     c14  = { 0, 0, 0, 0 };\n"
"//     c15  = { 0, 0, 0, 0 };\n"
"//     c16  = { 0, 0, 0, 0 };\n"
"//\n"
"//   tonemap_pedestal\n"
"//     c17  = { 0, 0, 0, 0 };\n"
"//     c18  = { 0, 0, 0, 0 };\n"
"//     c19  = { 0, 0, 0, 0 };\n"
"//\n"
"//   tonemap_bloom_contrast\n"
"//     c20  = { 0, 0, 0, 0 };\n"
"//\n"
"//   tonemap_bloom_gain\n"
"//     c21  = { 0, 0, 0, 0 };\n"
"//\n"
"//   tonemap_bloom_gain_inc\n"
"//     c22  = { 0, 0, 0, 0 };\n"
"//\n"
"//   tonemap_film_grain_gain\n"
"//     c23  = { 0, 0, 0, 0 };\n"
"//\n"
"\n"
"    ps_3_0\n"
"    def c0, 0, -0.5, 0, -1\n"
"    def c1, 2, -1, 0, 0\n"
"    dcl_texcoord v0\n"
"    dcl_2d s0\n"
"    texld r0, c0.x, s0\n"
"    mad r0.w, r0.x, c0.x, c0.y\n"
"    log r0.z, r0.y\n"
"    mov r1.xw, c0\n"
"    mad r0.w, c4.y, r0.w, r1.x\n"
"    mul r0.y, r0.z, c0.z\n"
"    log r0.z, r0.w\n"
"    rcp r0.y, r0.y\n"
"    mul r0.z, r0.z, c0.z\n"
"    mad r0.z, r0.z, r0.y, c0.w\n"
"    mad r0.z, c4.x, r0.z, -r1.w\n"
"    cmp r0.w, -r0.w, -c0.w, r0.z\n"
"    rcp r1.z, r0.x\n"
"    add r0.z, r0.x, -c2.x\n"
"    add r0.y, -c2.x, c2.y\n"
"    add r0.x, r1.z, c0.w\n"
"    rcp r0.y, r0.y\n"
"    mad r1.w, c4.y, r0.x, -r1.w\n"
"    mul_sat r2.w, r0.z, r0.y\n"
"    mov r0.xyz, c15\n"
"    add r1.xyz, -r0, c14\n"
"    mad r2.w, c1.x, r2.w, c1.y\n"
"    mad r2.xyz, -r2.w, r1, c15\n"
"    add r1.xyz, -r0, c16\n"
"    mov r0.xyz, c12\n"
"    add r3.xyz, -r0, c11\n"
"    add r0.xyz, -r0, c13\n"
"    mad r3.xyz, -r2.w, r3, c12\n"
"    mad r0.xyz, r2.w, r0, c12\n"
"    mad r1.xyz, r2.w, r1, c15\n"
"    cmp r0.xyz, r2.w, r0, r3\n"
"    cmp r1.xyz, r2.w, r1, r2\n"
"    add r2.xyz, r0, -c0.w\n"
"    rcp r2.x, r2.x\n"
"    rcp r2.y, r2.y\n"
"    rcp r2.z, r2.z\n"
"    add r3.xyz, -r0, -c0.w\n"
"    mul r1, r1, v0.y\n"
"    cmp r0.xyz, r0, r2, r3\n"
"    mad r1, r0, v0.x, r1\n"
"    mov r0.xyz, c18\n"
"    add r2.xyz, -r0, c17\n"
"    add r0.xyz, -r0, c19\n"
"    mad r2.xyz, -r2.w, r2, c18\n"
"    mad r0.xyz, r2.w, r0, c18\n"
"    lrp r3.w, -r2.w, c10.x, c10.y\n"
"    lrp r0.w, r2.w, c10.z, c10.y\n"
"    cmp r0.xyz, r2.w, r0, r2\n"
"    cmp r0.w, r2.w, r0.w, r3.w\n"
"    mad r1, r0, v0.z, r1\n"
"    lrp r0.x, -r2.w, c20.x, c20.y\n"
"    lrp r0.y, r2.w, c20.z, c20.y\n"
"    lrp r0.z, -r2.w, c21.x, c21.y\n"
"    lrp r0.w, r2.w, c21.z, c21.y\n"
"    cmp r0.x, r2.w, r0.y, r0.x\n"
"    cmp r0.y, r2.w, r0.w, r0.z\n"
"    lrp r3.z, -r2.w, c22.x, c22.y\n"
"    lrp r0.z, r2.w, c22.z, c22.y\n"
"    lrp r3.w, -r2.w, c23.x, c23.y\n"
"    lrp r0.w, r2.w, c23.z, c23.y\n"
"    cmp r0.z, r2.w, r0.z, r3.z\n"
"    cmp r0.w, r2.w, r0.w, r3.w\n"
"    mad oC0, r0, v0.w, r1\n"
"\n"
"// approximately 63 instruction slots used (1 texture, 62 arithmetic)\n"
;
static const char* h56_source(DWORD idx){return idx==0?h56_shader_0:idx==1?h56_shader_1:idx==2?h56_shader_2:0;}
