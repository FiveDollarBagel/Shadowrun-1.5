/* MENU7 / 199.21.8. Branch from FOV9 / 199.21.7 (MENU6 baseline).
 * MENU7 keeps the confirmed menu/settings/FOV behavior and hardens dedicated
 * browser failure returns. Any retail PublicMatch.xur fallback is replaced with
 * the consolidated Multiplayer scene before XUI parses it. Browser-flow state
 * is also normalized on teardown even if a failed join never armed the normal
 * dedicated-client state. Original private handlers remain authoritative for
 * Host/System Link/Local.
 */
#include "menu_assets.inc"
static DWORD g_menu_installed,g_menu_main_ready,g_menu_multi_ready,g_menu_public_ready,g_menu_training_ready,g_menu_settings_ready;
static DWORD g_menu_owner,g_menu_browser,g_menu_click_cont,g_menu_browser_flow;
typedef int (__thiscall *MENU_INIT_FN)(DWORD,DWORD,DWORD);
typedef int (__thiscall *MENU_BIND_FN)(DWORD,const unsigned short*,DWORD*);
typedef int (CDECL *MENU_OPEN_FN)(DWORD,DWORD,DWORD);
typedef void (CDECL *MENU_SOUND_FN)(void);
static const unsigned short menu_browser_id[]=L"btn_ServerBrowser";
static void menu_mode(int public_mode);
static DWORD g_menu_return_pending;
static int CDECL menu_return_host(DWORD a,DWORD b,DWORD c){
 if(g_menu_return_pending){
  int r;menu_mode(0);
  r=((MENU_OPEN_FN)(ULONG_PTR)(g_fov_base+0x21190))(a,b,c);
  if(r>=0&&g_menu_return_pending==1){g_menu_return_pending=2;m109_atomic_line("CI16 browser return guarded until explicit menu selection");}
  return r;
 }
 return ((MENU_OPEN_FN)(ULONG_PTR)(g_fov_base+0x20e50))(a,b,c);
}

static int CDECL menu_patch_asset(DWORD buffer,DWORD size){
 DWORD i,h=2166136261UL,old=0,tmp=0,changed=0,original,patched,*ready;
 const BYTE *src;BYTE *b=(BYTE*)(ULONG_PTR)buffer;MEMORY_BASIC_INFORMATION_LITE m;
 if(!g_menu_installed)return 0;
 if(size==sizeof(menu_main_bytes)){src=menu_main_bytes;original=MENU_MAIN_HASH;patched=MENU_MAIN_PATCHED;ready=&g_menu_main_ready;}
 else if(size==sizeof(menu_multi_bytes)){src=menu_multi_bytes;original=MENU_MULTI_HASH;patched=MENU_MULTI_PATCHED;ready=&g_menu_multi_ready;}
 else if(size==sizeof(menu_public_bytes)){src=menu_public_bytes;original=MENU_PUBLIC_HASH;patched=MENU_PUBLIC_PATCHED;ready=&g_menu_public_ready;}
 else if(size==sizeof(menu_training_bytes)){src=menu_training_bytes;original=MENU_TRAINING_HASH;patched=MENU_TRAINING_PATCHED;ready=&g_menu_training_ready;}
 else if(size==sizeof(menu_settings_bytes)){src=menu_settings_bytes;original=MENU_SETTINGS_HASH;patched=MENU_SETTINGS_PATCHED;ready=&g_menu_settings_ready;}
 else return 0;
 if(!guide72_range(buffer,size,0))return 0;
 for(i=0;i<size;++i)h=(h^b[i])*16777619UL;
 if(h==patched){*ready=1;return 1;}
 if(h!=original)return 0;
 if(!pVirtualQuery(b,&m,sizeof(m)))return 0;
 if(m.Type==0x40000UL||!guide72_range(buffer,size,1)){
  if(!pVirtualProtect(b,size,m.Type==0x20000UL?0x04:0x08,&old))return 0;
  changed=1;
 }
 for(i=0;i<size;++i)b[i]=src[i];
 if(changed)pVirtualProtect(b,size,old,&tmp);
 *ready=1;
 if(size==sizeof(menu_main_bytes))m109_atomic_line("MENU1 MAIN layout applied");
 else if(size==sizeof(menu_multi_bytes))m109_atomic_line("MENU1 MULTIPLAYER layout applied");
 else if(size==sizeof(menu_public_bytes))m109_atomic_line("MENU7 PUBLIC MATCH fallback remapped to MULTIPLAYER");
 else if(size==sizeof(menu_training_bytes))m109_atomic_line("MENU3 TRAINING transition layout applied");
 else m109_atomic_line("MENU6 SETTINGS hardened Product ID removal applied");
 return 1;
}
static int __thiscall menu_main_init(DWORD owner,DWORD a,DWORD b){
 g_menu_return_pending=0;
 if(g_menu_main_ready){DWORD h=*(DWORD*)(ULONG_PTR)(owner+0x5c);if(h)*(DWORD*)(ULONG_PTR)(owner+0x48)=h;}
 return ((MENU_INIT_FN)(ULONG_PTR)(g_fov_base+0x281e0))(owner,a,b);
}
static int __thiscall menu_multi_init(DWORD owner,DWORD a,DWORD b){
 DWORD h=0;g_menu_owner=0;g_menu_browser=0;g_menu_browser_flow=0;
 /* A cached return from the dedicated browser can still carry retail public
    selector bytes. The consolidated page is always the private/multiplayer
    container, so normalize them whenever this scene initializes. */
 menu_mode(0);
 if((g_menu_multi_ready||g_menu_public_ready)&&((MENU_BIND_FN)(ULONG_PTR)(g_fov_base+0x27b20))(owner,menu_browser_id,&h)>=0&&h&&h!=0xffffffffUL){
  g_menu_owner=owner;g_menu_browser=h;
  *(DWORD*)(ULONG_PTR)(owner+0x48)=h;*(DWORD*)(ULONG_PTR)(owner+0x4c)=h;
  m109_atomic_line("MENU1 MULTIPLAYER bound: Server Browser / Host Match / System Link / Local");
 }
 return ((MENU_INIT_FN)(ULONG_PTR)(g_fov_base+0x281e0))(owner,a,b);
}
static void menu_mode(int public_mode){
 /* Same flags set by the successful retail MainMenu private/public branches. */
 *(BYTE*)(ULONG_PTR)(g_fov_base+0xdb6405)=(BYTE)(public_mode!=0);
 *(BYTE*)(ULONG_PTR)(g_fov_base+0xdb6406)=(BYTE)(public_mode==0);
 *(BYTE*)(ULONG_PTR)(g_fov_base+0xdb63ed)=(BYTE)(public_mode==0);
 *(BYTE*)(ULONG_PTR)(g_fov_base+0xdb63ee)=(BYTE)(public_mode==0);
}
static void CDECL menu_probe_asset(DWORD buffer,DWORD size){
 /* MENU7: menu assets identified; no normal-run asset writes. */
 (void)buffer;(void)size;
}
static int CDECL menu_click(DWORD owner,DWORD sender,DWORD handled){
 int result;
 if(!(g_menu_multi_ready||g_menu_public_ready)||owner!=g_menu_owner||!g_menu_browser)return 0;
 if(sender!=g_menu_browser){
  if(sender==*(DWORD*)(ULONG_PTR)(owner+0xc)||sender==*(DWORD*)(ULONG_PTR)(owner+0x54)||sender==*(DWORD*)(ULONG_PTR)(owner+0x58)||sender==*(DWORD*)(ULONG_PTR)(owner+0x5c)){g_menu_return_pending=0;menu_mode(0);}
  return 0;
 }
 /* Match the private menu's transition guard, without latching it when merely
    opening a browser: the cached menu must accept input after browser Back. */
 if(!*(BYTE*)(ULONG_PTR)(owner+0x61)){
  g_menu_return_pending=0;
  ((MENU_SOUND_FN)(ULONG_PTR)(g_fov_base+0x277d0))();menu_mode(1);
  result=((MENU_OPEN_FN)(ULONG_PTR)(g_fov_base+0x36ba0))(*(DWORD*)(ULONG_PTR)(owner+0x2c),*(DWORD*)(ULONG_PTR)(owner+0x30),1);
  if(result<0){g_menu_browser_flow=0;menu_mode(0);m109_atomic_line("MENU1 SERVER_BROWSER native open failed");}
  else {g_menu_browser_flow=1;m109_atomic_line("MENU1 SERVER_BROWSER opened through retail DedicatedServer action");}
 }
 if(handled)*(DWORD*)(ULONG_PTR)handled=1;
 return 1;
}
__declspec(naked) static void menu_click_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 cld
 push dword ptr [ebx+48]
 push dword ptr [ebx+40]
 push dword ptr [ebx+24]
 call menu_click
 add esp,12
 test eax,eax
 jnz consumed
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 push ebx
 push ebp
 push esi
 mov esi,ecx
 jmp dword ptr [g_menu_click_cont]
consumed:
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 xor eax,eax
 ret 12
}}
static struct {DWORD rva,n;void *target;DWORD call;BYTE original[8];} menu_patches[]={
 {0x293d1,5,(void*)menu_main_init,1,{0xe8,0x0a,0xee,0xff,0xff}},
 {0x2f96b,5,(void*)menu_multi_init,1,{0xe8,0x70,0x88,0xff,0xff}},
 {0x2f980,5,(void*)menu_click_wrap,0,{0x53,0x55,0x56,0x8b,0xf1}},
};
static void menu_return_install(void){
 static const DWORD sites[]={0x2215b,0x3fbc9,0x5274d};
 BYTE old[3][5],patch[5];DWORD i,j;
 /* Exact retail Host Options callers and consolidated Multiplayer factory. */
 static const BYTE factory[]={0x8b,0x0d};
 if(!g_menu_installed||!guide72_signature(g_fov_base+0x21190,factory,2)||
    *(DWORD*)(ULONG_PTR)(g_fov_base+0x21192)!=g_fov_base+0xde2f58)return;
 for(i=0;i<3;i++){old[i][0]=0xe8;*(DWORD*)(old[i]+1)=0x20e50-sites[i]-5;
  if(!guide72_signature(g_fov_base+sites[i],old[i],5))return;}
 for(i=0;i<3;i++){patch[0]=0xe8;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)menu_return_host-(g_fov_base+sites[i]+5);
  if(!guide72_patch(g_fov_base+sites[i],patch,5)){
   for(j=0;j<i;j++)guide72_patch(g_fov_base+sites[j],old[j],5);return;}}
 m109_atomic_line("CI15 browser return factory guards installed");
}
static void menu_install(void){DWORD i,j;BYTE patch[8];
 if(g_menu_installed||!g_fov_installed||!g_guide72_flush)return;
 for(i=0;i<3;++i)if(!guide72_signature(g_fov_base+menu_patches[i].rva,menu_patches[i].original,menu_patches[i].n)){
  m109_atomic_line("MENU1 INSTALL_FAILED retail signature; menus unchanged");return;
 }
 g_menu_click_cont=g_fov_base+0x2f985;
 for(i=0;i<3;++i){
  for(j=0;j<8;++j)patch[j]=0x90;patch[0]=(BYTE)(menu_patches[i].call?0xe8:0xe9);
  *(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)menu_patches[i].target-(g_fov_base+menu_patches[i].rva+5);
  if(!guide72_patch(g_fov_base+menu_patches[i].rva,patch,menu_patches[i].n)){
   while(i){--i;if(!guide72_patch(g_fov_base+menu_patches[i].rva,menu_patches[i].original,menu_patches[i].n))m109_atomic_line("MENU1 ROLLBACK_FAILED");}
   m109_atomic_line("MENU1 INSTALL_FAILED patch transaction");return;
  }
 }
 g_menu_installed=1;m109_atomic_line("MENU7 199.21.8 INSTALLED failed-join Public Match fallback -> MULTIPLAYER; MENU6 + FOV9 baseline preserved");
}
