/* SB1: one Search all tab. Exact HD resource recognition, private memory only.
 * Resource allocation stays the original length; removed serialized nodes and
 * timelines are replaced with padding outside the shortened DATA section. */
#include "browser_asset_data.inc"
static DWORD g_sb1_asset_ready;
static int sb1_patch_asset(DWORD addr,DWORD size){
 DWORD i,h=2166136261UL,old=0,tmp=0,protect=0;MEMORY_BASIC_INFORMATION_LITE m;
 BYTE *b=(BYTE*)(ULONG_PTR)addr;
 if(!g_br1_installed||size!=SB1_ASSET_SIZE||!guide72_range(addr,size,0))return 0;
 for(i=0;i<size;++i)h=(h^b[i])*16777619UL;
 if(h==SB1_PATCHED_HASH){g_sb1_asset_ready=1;return 1;}
 if(h!=SB1_ORIGINAL_HASH||!pVirtualQuery(b,&m,sizeof(m)))return 0;
 if(m.Type==0x40000UL||!guide72_range(addr,size,1)){
  if(!pVirtualProtect||!pVirtualProtect(b,size,m.Type==0x20000UL?4:8,&old))return 0;
  protect=1;
 }
 for(i=0;i<size;++i)b[i]=sb1_browser_asset[i];
 if(protect)pVirtualProtect(b,size,old,&tmp);
 g_sb1_asset_ready=1;
 append_line("SB1 browser layout: Search all only; Name Search raised; Favorites/Recent nodes and animations removed");
 return 1;
}
