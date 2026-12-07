/* SB1 keeps BR1 Gold cleanup and replaces tab selection with Search all.
 * No Resources or on-disk EXE edits; no custom Recent filtering remains. */
static DWORD g_br1_bind_cont,g_br1_native_show;
static volatile DWORD g_br1_gold[65536];
static DWORD g_br1_details_cont,g_br1_details_name;
typedef LONG (STDCALL *BR1_POSITION_FN)(DWORD,float*);
static BR1_POSITION_FN g_br1_get_position,g_br1_set_position;
static void br1_move_counter(BYTE *owner){
 DWORD live=*(DWORD*)(owner+0x70),gold=*(DWORD*)(owner+0x74),i;float p[3],q[3];
 if(!live||!gold||live==0xffffffff||gold==0xffffffff||!g_br1_get_position||!g_br1_set_position)return;
 if(g_br1_get_position(live,p)<0||g_br1_get_position(gold,q)<0)return;
 for(i=0;i<3;i++)if(!(p[i]>=-16384&&p[i]<=16384&&q[i]>=-16384&&q[i]<=16384))return;
 p[1]=q[1];g_br1_set_position(live,p); /* preserve original X/Z and text/style */
}
static void CDECL br1_details_bind(BYTE *owner){
 DWORD h;if(!guide72_range((DWORD)(ULONG_PTR)owner,0x5c,0))return;
 h=*(DWORD*)(owner+0x58);if(!h||h==0xffffffff)return;
 /* checkbox_gold owns both its caption and checkbox graphic. */
 g_br1_gold[h&0xffff]=h;g_guide72_enable(h,0);g_guide72_show(h,0);
}
__declspec(naked) static void br1_details_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,210h
 and esp,0fffffff0h
 fxsave [esp]
 fninit
 cld
 push esi
 call br1_details_bind
 add esp,4
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 lea edi,[esi+5Ch]
 push edi
 push dword ptr [g_br1_details_name]
 jmp dword ptr [g_br1_details_cont]
}}

static void CDECL br1_gold_filter(DWORD h,DWORD evt){
 DWORD msg,payload;
 if(!h||g_br1_gold[h&0xffff]!=h)return;
 /* guide72_filter has already validated evt's 20-byte header. */
 msg=*(DWORD*)(ULONG_PTR)(evt+4);
 if(msg!=GUIDE72_SHOW_MESSAGE&&msg!=GUIDE72_ENABLE_MESSAGE)return;
 if(*(DWORD*)(ULONG_PTR)(evt+12)!=4)return;
 payload=*(DWORD*)(ULONG_PTR)(evt+16);
 if(guide72_range(payload,4,1))*(DWORD*)(ULONG_PTR)payload=0;
}
static void CDECL br1_gold_bind(BYTE *owner){
 DWORD i,h;static const DWORD offsets[2]={0x74,0x8c};
 if(!guide72_range((DWORD)(ULONG_PTR)owner,0x90,0))return;
 br1_move_counter(owner);
 for(i=0;i<2;i++){
  h=*(DWORD*)(owner+offsets[i]);if(!h||h==0xffffffff)continue;
  g_br1_gold[h&0xffff]=h;g_guide72_enable(h,0);g_guide72_show(h,0);
 }
}
typedef void (CDECL *SB1_MODE_FN)(DWORD);
static SB1_MODE_FN g_sb1_set_mode;
static void CDECL sb1_browser_bind(BYTE *owner){
 br1_gold_bind(owner);
 /* Native init already schedules the first refresh. Clear a previous mode;
    no custom history/filter/periodic refresh remains. */
 if(g_sb1_set_mode)g_sb1_set_mode(0);
}
__declspec(naked) static void br1_bind_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,210h
 and esp,0fffffff0h
 fxsave [esp]
 fninit
 cld
 push esi
 call sb1_browser_bind
 add esp,4
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 mov ecx,[ebp]
 push ecx
 mov eax,1
 jmp dword ptr [g_br1_bind_cont]
}}
/* Replaces only the GoldPicture Show call. Stack/calling convention and the
   ordinary lock icon's own Show call are unchanged. */
__declspec(naked) static void br1_gold_row_wrap(void){__asm{
 mov eax,0
 jmp dword ptr [g_br1_native_show]
}}
static void br1_install(void){
 BYTE *exe;DWORD i,j,old[5],tmp;int writable=0;
 static const DWORD rvas[5]={0x575e6,0x56bcd,0x5b860,0x576ee,0x56188};
 static const DWORD sizes[5]={9,5,9,6,5};
 static const BYTE sig[5][9]={
  {0x8b,0x4d,0x00,0x51,0xb8,0x01,0x00,0x00,0x00},
  {0xe8,0x6e,0xca,0xff,0xff},
  {0x8d,0x7e,0x5c,0x57,0x68,0,0,0,0},
  {0x8b,0x4e,0x5c,0x89,0x4e,0x48},
  {0x3b,0x6e,0x5c,0x75,0x2e}};
 static const BYTE mode_sig[21]={0xa1,0,0,0,0,0x85,0xc0,0x74,0x0b,0x8b,0x4c,0x24,0x04,0x89,0x48,0x30,0xc6,0x40,0x44,0x01,0xc3};
 const void *wrappers[3]={br1_bind_wrap,br1_gold_row_wrap,br1_details_wrap};
 if(g_br1_installed)return;
 exe=(BYTE*)(ULONG_PTR)ct_title_base();
 if(!exe||!pVirtualProtect||!g_guide72_installed||!g_guide72_flush||!g_guide72_show||!g_guide72_enable){append_line("SB1 not installed: native UI helper unavailable");return;}
 for(i=0;i<5;i++)for(j=0;j<sizes[i];j++)if(!(i==2&&j>=5)&&exe[rvas[i]+j]!=sig[i][j]){
  append_line("SB1 not installed: retail browser signature mismatch");return;
 }
 for(i=0;i<21;i++)if(!(i>=1&&i<=4)&&exe[0x53960+i]!=mode_sig[i]){
  append_line("SB1 not installed: browser mode signature mismatch");return;
 }
 if(*(DWORD*)(exe+0x53961)!=(DWORD)(ULONG_PTR)(exe+0xde7e34)||
    *(DWORD*)(exe+0x5b865)!=(DWORD)(ULONG_PTR)(exe+0xb1a228)||
    exe[0x781211]!=0xff||exe[0x781212]!=0x35||
    *(DWORD*)(exe+0x781213)!=(DWORD)(ULONG_PTR)(exe+0x15871c4)||
    exe[0x781239]!=0xff||exe[0x78123a]!=0x35||
    *(DWORD*)(exe+0x78123b)!=(DWORD)(ULONG_PTR)(exe+0x15871c4)){
  append_line("SB1 not installed: native layout signature mismatch");return;
 }
 /* Acquire all regions first. Shared pages unwind in reverse order. */
 for(i=0;i<5;i++){
  if(!pVirtualProtect(exe+rvas[i],sizes[i],0x40,&old[i]))break;
  writable++;
 }
 if(writable!=5){
  while(writable){i=--writable;pVirtualProtect(exe+rvas[i],sizes[i],old[i],&tmp);}
  append_line("SB1 not installed: browser patch protection failed");return;
 }
 g_br1_bind_cont=(DWORD)(ULONG_PTR)exe+0x575ef;
 g_br1_native_show=(DWORD)(ULONG_PTR)exe+0x53640;
 g_br1_details_cont=(DWORD)(ULONG_PTR)exe+0x5b869;
 g_br1_details_name=(DWORD)(ULONG_PTR)exe+0xb1a228;
 g_br1_get_position=(BR1_POSITION_FN)(exe+0x781211);
 g_br1_set_position=(BR1_POSITION_FN)(exe+0x781239);
 g_sb1_set_mode=(SB1_MODE_FN)(exe+0x53960);
 g_br1_visibility_filter=br1_gold_filter;
 for(i=0;i<3;i++){
  BYTE*q=exe+rvas[i];q[0]=(i==1)?0xe8:0xe9;
  *(DWORD*)(q+1)=(DWORD)(ULONG_PTR)wrappers[i]-(DWORD)(ULONG_PTR)(q+5);
  for(j=5;j<sizes[i];j++)q[j]=0x90;
 }
 exe[0x576f0]=0x64; /* initial selection = btn_SearchAll, never Favorites */
 exe[0x56188]=0xe9;*(DWORD*)(exe+0x56189)=0x561eb-0x5618d;
 /* Click handler now goes from Refresh directly to Search all/Name Search. */
 for(i=5;i>0;){--i;pVirtualProtect(exe+rvas[i],sizes[i],old[i],&tmp);}
 g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffff,exe+0x56188,0x56e1);
 g_br1_installed=1;
 append_line("SB1 Search all default; retired tab handlers bypassed; Gold cleanup retained");
}
