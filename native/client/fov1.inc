/* FOV2 /199.18.2. Adds help text to the user-confirmed FOV1 slider.
 * All resource edits are private process memory. No disk game assets changed.
 * Reuses hidden native ListMotionBlur XuiSlider; original MotionBlur setting
 * continues to be read/applied from the native settings record, never the FOV.
 */
/* FOV9 / 199.21.7: retail Shadowrun horizontal FOV (85 degrees) is now
 * the slider minimum/default; the maximum remains 120. The FOV8 native
 * pass-0 camera implementation is otherwise unchanged. */
#include "fov_asset_patch.inc"
#include "fov_help_patch.inc"
typedef DWORD (STDCALL *FOV_RANGE_FN)(DWORD,int,int);
typedef DWORD (STDCALL *FOV_VALUE_FN)(DWORD,int);
typedef DWORD (STDCALL *FOV_GET_FN)(DWORD,int*);
typedef DWORD (STDCALL *FOV_FILENAME_FN)(HMODULE,char*,DWORD);
typedef BOOL (STDCALL *FOV_WRITE_FN)(const char*,const char*,const char*,const char*);
typedef void (__attribute__((thiscall)) *FOV_PROJECTION_FN)(void*,float,float,const float*,float,int);
static FOV_RANGE_FN fov_set_range;
static FOV_VALUE_FN fov_set_value;
static FOV_GET_FN fov_get_value;
static FOV_PROJECTION_FN fov_projection;
static FOV_WRITE_FN fov_write_ini;
static DWORD g_fov_base,g_fov_installed,g_fov_asset_ready,g_fov_owner,g_fov_handle;
static DWORD g_fov_camera,g_fov_last_camera,g_fov_revision=1,g_fov_last_revision;
static DWORD g_fov_projection_scope,g_fov_session_reset_count,g_fov8_raw_logs;
static int g_fov_degrees=85;
static float g_fov_radians=1.4835298641951802f;
static float g_fov_last_m00;
static char g_fov_path[300];
static DWORD g_fov_asset_cont,g_fov_bind_cont,g_fov_poll_cont,g_fov_frame_cont,g_fov_projection_cont;
static DWORD g_fov_show_original,g_fov_reset_original;
static DWORD g_fov_asset_count,g_fov_camera_count;

static void fov_log_value(const char *tag,DWORD value){char s[120],*p=s;p=m109_cat(p,tag);p=m109_hex(p,value);*p=0;m109_atomic_line(s);}
static int fov_parse(const char *s){int v=0,n=0;while(*s>='0'&&*s<='9'&&n<4){v=v*10+(*s++-'0');++n;}return n&&!*s&&v>=85&&v<=120?v:85;}
static void fov_save(void){char v[16];if(!fov_write_ini||!g_fov_path[0])return;u32dec(v,(DWORD)g_fov_degrees);if(!fov_write_ini("Video","HorizontalFOV",v,g_fov_path))append_line("FOV1 SAVE_FAILED");}
static void fov_choose(int degrees){if(degrees<85)degrees=85;if(degrees>120)degrees=120;if(degrees==g_fov_degrees)return;g_fov_degrees=degrees;g_fov_radians=(float)degrees*0.017453292519943295f;++g_fov_revision;fov_save();fov_log_value("FOV1 VALUE degrees=",(DWORD)degrees);}
static void fov_load(void){HMODULE k=find_module("kernel32.dll");FOV_FILENAME_FN name;DWORD n,i;char value[20];
 name=k?(FOV_FILENAME_FN)pGetProcAddress(k,"GetModuleFileNameA"):0;
 fov_write_ini=k?(FOV_WRITE_FN)pGetProcAddress(k,"WritePrivateProfileStringA"):0;
 if(!name)return;n=name(0,g_fov_path,260);if(!n||n>=260){g_fov_path[0]=0;return;}
 for(i=n;i&&g_fov_path[i-1]!='\\'&&g_fov_path[i-1]!='/';--i){}if(!i){g_fov_path[0]=0;return;}
 *m109_cat(g_fov_path+i,"Shadowrun_FOV.ini")=0;
 if(pGetPrivateProfileStringA){pGetPrivateProfileStringA("Video","HorizontalFOV","85",value,sizeof(value),g_fov_path);g_fov_degrees=fov_parse(value);g_fov_radians=(float)g_fov_degrees*0.017453292519943295f;}
}
#include "video_bloom.inc"
#include "arm_model.inc"
static void CDECL fov_patch_help(DWORD buffer,DWORD size){DWORD i,h=2166136261UL,old=0,tmp=0,changed=0;MEMORY_BASIC_INFORMATION_LITE m;BYTE *b=(BYTE*)(ULONG_PTR)buffer;
 if(size!=FOV_HELP_SIZE||!guide72_range(buffer,size,0))return;
 for(i=0;i<size;++i)h=(h^b[i])*16777619UL;
 if(h==FOV_HELP_PATCHED_HASH)return;
 if(h!=FOV_HELP_ORIGINAL_HASH)return;
 for(i=0;i<sizeof(fov_help_edits)/sizeof(fov_help_edits[0]);++i)if(b[fov_help_edits[i].offset]!=fov_help_edits[i].old_value)return;
 if(!pVirtualQuery(b,&m,sizeof(m)))return;
 if(m.Type==0x40000UL||!guide72_range(buffer,size,1)){
  if(!pVirtualProtect(b,size,m.Type==0x20000UL?0x04:0x08,&old)){append_line("FOV2 HELP_READ_ONLY unsupported mapping");return;}changed=1;
 }
 for(i=0;i<sizeof(fov_help_edits)/sizeof(fov_help_edits[0]);++i)b[fov_help_edits[i].offset]=fov_help_edits[i].new_value;
 if(changed)pVirtualProtect(b,size,old,&tmp);
 append_line("FOV2 HELP_TEXT patched: Higher values give you a wider view.");
}
static void CDECL fov_patch_asset(DWORD buffer,DWORD size){DWORD i,h=2166136261UL,old=0,tmp=0,changed=0;MEMORY_BASIC_INFORMATION_LITE m;BYTE *b=(BYTE*)(ULONG_PTR)buffer;
 if(sb1_patch_asset(buffer,size)||mi_patch_asset(buffer,size)||hd1_patch_asset(buffer,size)||host_patch_asset(buffer,size)||menu_patch_asset(buffer,size))return;
 /* MENU6 keeps the former capture hook as a no-op; normal runs do not write
    menu sibling assets to disk. */
 menu_probe_asset(buffer,size);
 if(size==FOV_HELP_SIZE){fov_patch_help(buffer,size);return;}
 if(size!=FOV_ASSET_SIZE||!guide72_range(buffer,size,0))return;
 for(i=0;i<size;++i)h=(h^b[i])*16777619UL;
 if(h==FOV_ASSET_PATCHED_HASH){g_fov_asset_ready=1;return;}
 if(h!=FOV_ASSET_ORIGINAL_HASH)return;
 for(i=0;i<sizeof(fov_asset_edits)/sizeof(fov_asset_edits[0]);++i)if(b[fov_asset_edits[i].offset]!=fov_asset_edits[i].old_value)return;
 if(!pVirtualQuery(b,&m,sizeof(m)))return;
 if(m.Type==0x40000UL||!guide72_range(buffer,size,1)){
  /* Mapped assets always use private copy-on-write, including writable views. */
  if(!pVirtualProtect(b,size,m.Type==0x20000UL?0x04:0x08,&old)){append_line("FOV1 ASSET_READ_ONLY unsupported mapping");return;}changed=1;
 }
 for(i=0;i<sizeof(fov_asset_edits)/sizeof(fov_asset_edits[0]);++i)b[fov_asset_edits[i].offset]=fov_asset_edits[i].new_value;
 if(changed)pVirtualProtect(b,size,old,&tmp);
 g_fov_asset_ready=1;if(++g_fov_asset_count<=8)append_line("FOV1 VIDEO_LAYOUT patched private memory; native slider in AspectRatio row");
}
static void CDECL fov_bind(DWORD owner){DWORD h;int result;
 if(!g_fov_installed||!g_fov_asset_ready)return;
 h=*(DWORD*)(ULONG_PTR)(owner+0x68);if(!h)return;
 result=(int)fov_set_range(h,85,120);if(result<0){fov_log_value("FOV1 RANGE_FAILED hr=",(DWORD)result);return;}
 result=(int)fov_set_value(h,g_fov_degrees);if(result<0){fov_log_value("FOV1 VALUE_FAILED hr=",(DWORD)result);return;}
 g_fov_owner=owner;g_fov_handle=h;
 ((GUIDE72_SET_FN)(ULONG_PTR)(g_fov_base+GUIDE72_SHOW_RVA))(h,1);
 ((GUIDE72_SET_FN)(ULONG_PTR)(g_fov_base+GUIDE72_ENABLE_RVA))(h,1);
 fov_log_value("FOV1 BIND slider=",h);
}
static DWORD STDCALL fov_sync(DWORD h,int original){if(!g_fov_asset_ready)return fov_set_value(h,original);return fov_set_value(h,g_fov_degrees);}
static void CDECL fov_poll(DWORD owner){int v;if(owner!=g_fov_owner||!g_fov_asset_ready)return;
 if(*(DWORD*)(ULONG_PTR)(owner+0x68)!=g_fov_handle)return;
 if((int)fov_get_value(g_fov_handle,&v)>=0&&v>=85&&v<=120)fov_choose(v);
}
static void CDECL fov_reset(DWORD owner){if(owner!=g_fov_owner||!g_fov_asset_ready)return;fov_choose(85);fov_set_value(g_fov_handle,85);}
static void CDECL fov_camera_frame(DWORD camera){DWORD p,oldraw,newraw,need;float *v;
 if(!g_fov_installed||!camera)return;
 /* FOV8: use the actual pass-0 raw FOV field at +0x5C. FOV7 accidentally
    wrote +0x54, which is a different camera field and caused culling/viewmodel
    corruption. Passes 1/2 remain completely retail. */
 if(*(DWORD*)(ULONG_PTR)camera!=g_fov_base+0xb46e44UL)return;
 if(*(DWORD*)(ULONG_PTR)(camera+0x168)<1)return;
 p=*(DWORD*)(ULONG_PTR)(camera+0x164);if(!p)return;v=(float*)(ULONG_PTR)p;
 arm_camera_update(v,*(DWORD*)(ULONG_PTR)(camera+0x168));
 g_fov_camera=camera;
 oldraw=*(DWORD*)(ULONG_PTR)(p+0x5c);newraw=*(DWORD*)(ULONG_PTR)&g_fov_radians;
 need=(camera!=g_fov_last_camera)||(g_fov_last_revision!=g_fov_revision)||(oldraw!=newraw)||(v[0]!=g_fov_last_m00);
 if(oldraw!=newraw){
  *(DWORD*)(ULONG_PTR)(p+0x5c)=newraw;
  if(++g_fov8_raw_logs<=16){char s[180],*q=s;q=m109_cat(q,"FOV8 RAW camera=");q=m109_hex(q,camera);q=m109_cat(q," old=");q=m109_hex(q,oldraw);q=m109_cat(q," new=");q=m109_hex(q,newraw);*q=0;m109_atomic_line(s);}
 }
 if(!need)return;
 /* Call the retail setter with the now-correct native raw FOV pointer. No
    projection instruction substitution is installed in FOV8. */
 fov_projection((void*)(ULONG_PTR)camera,v[0x54/4],v[0x58/4],v+0x5c/4,v[0x40/4],0);
 g_fov_last_camera=camera;g_fov_last_revision=g_fov_revision;g_fov_last_m00=v[0];
 if(++g_fov_camera_count<=4)fov_log_value("FOV8 PLAYER_CAMERA=",camera);
}
static void fov_session_reset(const char *reason){char s[128],*q=s;
 arm_camera_update(0,0);
 g_fov_camera=0;g_fov_last_camera=0;g_fov_last_revision=0;g_fov_last_m00=0.0f;g_fov_projection_scope=0;
 if(g_fov_installed&&++g_fov_session_reset_count<=8){q=m109_cat(q,"FOV8 CAMERA_RESET reason=");q=m109_cat(q,reason);*q=0;m109_atomic_line(s);}
}

/* Native hooks preserve flags, all GPRs, x87 and SSE state. */
__declspec(naked) static void fov_asset_wrap(void){__asm{
    pushfd
    pushad
    mov ebx,esp
    sub esp,528
    and esp,-16
    fxsave [esp]
    cld
    push dword ptr [ebp-0x14]
    push dword ptr [ebp-4]
    call fov_patch_asset
    add esp,8
    push ebp
    call video_scene
    add esp,4
    fxrstor [esp]
    mov esp,ebx
    popad
    popfd
    mov eax,dword ptr [ebp-4]
    mov ebx,dword ptr [ebp-0x14]
    jmp dword ptr [g_fov_asset_cont]
}}
__declspec(naked) static void fov_bind_wrap(void){__asm{
    pushfd
    pushad
    mov ebx,esp
    sub esp,528
    and esp,-16
    fxsave [esp]
    cld
    push esi
    call fov_bind
    add esp,4
    fxrstor [esp]
    mov esp,ebx
    popad
    popfd
    pop edi
    pop esi
    pop ebp
    pop ebx
    pop ecx
    jmp dword ptr [g_fov_bind_cont]
}}
__declspec(naked) static void fov_poll_wrap(void){__asm{
    pushfd
    pushad
    mov ebx,esp
    sub esp,528
    and esp,-16
    fxsave [esp]
    cld
    push edi
    call fov_poll
    add esp,4
    fxrstor [esp]
    mov esp,ebx
    popad
    popfd
    cmp byte ptr [edi+0xbc],0
    jmp dword ptr [g_fov_poll_cont]
}}
__declspec(naked) static void fov_frame_wrap(void){__asm{
    pushfd
    pushad
    mov ebx,esp
    sub esp,528
    and esp,-16
    fxsave [esp]
    cld
    push edi
    call fov_camera_frame
    add esp,4
    fxrstor [esp]
    mov esp,ebx
    popad
    popfd
    cmp dword ptr [edi+0x168],2
    jmp dword ptr [g_fov_frame_cont]
}}
__declspec(naked) static void fov_reset_wrap(void){__asm{
    pushfd
    pushad
    mov ebx,esp
    sub esp,528
    and esp,-16
    fxsave [esp]
    cld
    push edi
    call fov_reset
    add esp,4
    fxrstor [esp]
    mov esp,ebx
    popad
    popfd
    
    jmp dword ptr [g_fov_reset_original]
}}
__declspec(naked) static void fov_show_wrap(void){__asm{
    pushfd
    cmp dword ptr [g_fov_asset_ready],0
    je fov_show_original
    mov eax,1
fov_show_original:
    popfd
    jmp dword ptr [g_fov_show_original]
}}
__declspec(naked) static void fov_keep_motionblur(void){__asm{
    /* The saved native MotionBlur field is already current. Do not replace it
       with this slider's FOV; allow all native Apply/Cancel settings to run. */
    pushfd
    cmp dword ptr [g_fov_asset_ready],0
    je fov_keep_original
    popfd
    xor eax,eax
    ret 8
fov_keep_original:
    popfd
    jmp dword ptr [fov_get_value]
}}
__declspec(naked) static void fov_projection_wrap(void){__asm{
    pushfd
    cmp dword ptr [g_fov_projection_scope],0
    je fov_projection_original
    cmp edi,dword ptr [g_fov_camera]
    jne fov_projection_original
    test ebx,ebx
    jne fov_projection_original
    cmp dword ptr [g_fov_installed],0
    je fov_projection_original
    fld dword ptr [g_fov_radians]
    jmp fov_projection_resume
fov_projection_original:
    fld dword ptr [eax]
fov_projection_resume:
    popfd
    movss dword ptr [esp+0x3c],xmm0
    jmp dword ptr [g_fov_projection_cont]
}}

static struct {DWORD rva,n;void *target;DWORD call;BYTE original[8];} fov_patches[]={
 {0x007988d7,6,(void*)fov_asset_wrap,0,{0x8b,0x45,0xfc,0x8b,0x5d,0xec}},
 {0x000349c7,5,(void*)fov_bind_wrap,0,{0x5f,0x5e,0x5d,0x5b,0x59}},
 {0x000350d1,7,(void*)fov_poll_wrap,0,{0x80,0xbf,0xbc,0x00,0x00,0x00,0x00}},
 {0x004f8f33,7,(void*)fov_frame_wrap,0,{0x83,0xbf,0x68,0x01,0x00,0x00,0x02}},
 {0x00034952,5,(void*)fov_show_wrap,1,{0xe8,0x79,0xf5,0xff,0xff}},
 {0x0003507f,5,(void*)fov_sync,1,{0xe8,0x53,0xcc,0x74,0x00}},
 {0x00034a6f,5,(void*)fov_keep_motionblur,1,{0xe8,0x8d,0xd2,0x74,0x00}},
 {0x00034b25,5,(void*)fov_reset_wrap,1,{0xe8,0x96,0xa2,0x30,0x00}},
};
static void fov_install(void){DWORD base=ct_title_base(),i,j;BYTE bytes[8];
 if(g_fov_installed||!base||!g_guide72_flush)return;
 for(i=0;i<sizeof(fov_patches)/sizeof(fov_patches[0]);++i){
  if(!guide72_signature(base+fov_patches[i].rva,fov_patches[i].original,fov_patches[i].n)){
   fov_log_value("FOV1 INSTALL_FAILED signature rva=",fov_patches[i].rva);return;
  }
 }
 g_fov_base=base;fov_load();
 fov_set_range=(FOV_RANGE_FN)(ULONG_PTR)(base+0x781c59);
 fov_set_value=(FOV_VALUE_FN)(ULONG_PTR)(base+0x781cd7);
 fov_get_value=(FOV_GET_FN)(ULONG_PTR)(base+0x781d01);
 fov_projection=(FOV_PROJECTION_FN)(ULONG_PTR)(base+0x13eeb0);
 g_fov_asset_cont=base+0x7988dd;g_fov_bind_cont=base+0x349cc;
 g_fov_poll_cont=base+0x350d8;g_fov_frame_cont=base+0x4f8f3a;
 g_fov_projection_cont=base+0x13ef60;g_fov_show_original=base+0x33ed0;
 g_fov_reset_original=base+0x33edc0;
 for(i=0;i<sizeof(fov_patches)/sizeof(fov_patches[0]);++i){
  for(j=0;j<8;++j)bytes[j]=0x90;
  bytes[0]=(BYTE)(fov_patches[i].call?0xe8:0xe9);
  *(DWORD*)(bytes+1)=(DWORD)(ULONG_PTR)fov_patches[i].target-(base+fov_patches[i].rva+5);
  if(!guide72_patch(base+fov_patches[i].rva,bytes,fov_patches[i].n)){
   while(i){--i;if(!guide72_patch(base+fov_patches[i].rva,fov_patches[i].original,fov_patches[i].n))append_line("FOV1 ROLLBACK_FAILED");}
   append_line("FOV1 INSTALL_FAILED patch transaction");return;
  }
 }
 g_fov_installed=1;
 video_install(base);
 arm_model_install();
 append_line("FOV9 199.21.7 INSTALLED retail-default 85-120 range; FOV8 native pass0 method preserved");
 fov_log_value("FOV1 INITIAL degrees=",(DWORD)g_fov_degrees);
}
