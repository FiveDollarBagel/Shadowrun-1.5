/* HD1 /199.25.1: private-memory compatibility for HD UI contributor HD UI 1.1.0.
 * Recognize exact published HD resources. Merge RE controls without touching
 * gameplay/networking or changing archive offsets, file sizes or signatures.
 * Original retail assets still go through their existing patchers.
 */
#include "hd1_assets.inc"
#include "hd53_video.inc"
static int hd1_patch_asset(DWORD addr,DWORD size){
 DWORD i,j,h=2166136261UL,old=0,tmp=0,protect=0,target,kind=0;BYTE *b=(BYTE*)(ULONG_PTR)addr;
 const BYTE *src=0;MEMORY_BASIC_INFORMATION_LITE m;
 if(!g_fov_installed)return 0;
 for(i=0;i<sizeof(hd1_assets)/sizeof(hd1_assets[0]);++i)if(hd1_assets[i].size==size)break;
 if(size!=HD1_SKIN_SIZE&&i==sizeof(hd1_assets)/sizeof(hd1_assets[0]))return 0;
 if(!guide72_range(addr,size,0))return 0;
 for(j=0;j<size;++j)h=(h^b[j])*16777619UL;
 if(size==HD1_SKIN_SIZE){
  if(h==HD1_SKIN_PATCHED)return 1;
  if(h!=HD1_SKIN_ORIGINAL)return 0;
  target=HD1_SKIN_PATCHED;
 }else{
  for(i=0;i<sizeof(hd1_assets)/sizeof(hd1_assets[0]);++i)
   if(hd1_assets[i].size==size&&(h==hd1_assets[i].original||h==hd1_assets[i].patched||(hd1_assets[i].kind==2&&h==0x56b56cedUL)||(hd1_assets[i].kind==1&&(h==HD1_EDIT_HASH||h==RULES_hd1_host_FNV||h==RULES_hd1_edit_FNV))||(hd1_assets[i].kind==4&&(h==0x3234a228UL||h==0xd33b642dUL||h==0xc9eb487bUL))))break;
  if(i==sizeof(hd1_assets)/sizeof(hd1_assets[0]))return 0;
  kind=hd1_assets[i].kind;
  if((kind==1||kind==2)&&!g_host_installed)return 0;
  if(kind==2&&!g_host_lobby_hooks)return 0;
  if(kind==3&&!g_menu_installed)return 0;
  src=hd1_assets[i].data;target=hd1_assets[i].patched;
  if(kind==4){src=hd53_video;target=0xc9eb487bUL;}
  if(kind==1&&g_host32_creating){src=hd1_edit;target=HD1_EDIT_HASH;}
  if(kind==1&&rules_ready){src=g_host32_creating?rules_hd1_edit:rules_hd1_host;target=g_host32_creating?RULES_hd1_edit_FNV:RULES_hd1_host_FNV;}
 }
 if(h!=target){
  if(!pVirtualQuery(b,&m,sizeof(m)))return 0;
  if(m.Type==0x40000UL||!guide72_range(addr,size,1)){
   if(!pVirtualProtect(b,size,m.Type==0x20000UL?4:8,&old))return 0;protect=1;
  }
  if(src){for(j=0;j<size;++j)b[j]=src[j];}
  else{for(j=0;j<sizeof(hd1_skin_edits)/sizeof(hd1_skin_edits[0]);++j)b[hd1_skin_edits[j].offset]=hd1_skin_edits[j].value;}
  if(protect)pVirtualProtect(b,size,old,&tmp);
  m109_atomic_line("HD1 merged native UI resource applied");
 }
 if(kind==1||kind==2)g_host_ready[kind]=1;
 if(kind==2)m109_atomic_line("MP1c HD lobby navigation asset verified; guest Team.Down -> Ready");
 if(kind==3)g_menu_training_ready=1;
 if(kind==4)g_fov_asset_ready=1;
 return 1;
}
