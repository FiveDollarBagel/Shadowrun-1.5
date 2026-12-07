/* MU1: reproduce the three resource-loader patches in the supplied
 * Shadowrun-Modding-Unlock.asi (SHA256 feea2813...84b2e).
 * Applied on process attach before the game's entry point, without ASI loading.
 */
typedef BOOL (STDCALL *MU1_FLUSH)(HANDLE,const void*,DWORD);
static const DWORD mu1_rva[3]={0x87730,0x9801b,0x98546};
static const BYTE mu1_before[3][5]={{0x51,0x8b,0x0d,0xe0,0xde},{0xe8,0x10,0xfc,0xff,0xff},{0xe8,0xe5,0xf6,0xff,0xff}};
static const BYTE mu1_after[3][5]={{0x33,0xc0,0xb0,0x01,0xc3},{0x90,0x90,0x90,0x90,0x90},{0x90,0x90,0x90,0x90,0x90}};
static int mu1_equal(const BYTE*a,const BYTE*b){DWORD i;for(i=0;i<5;i++)if(a[i]!=b[i])return 0;return 1;}
static int mu1_apply(BYTE*base,PFN_VirtualProtect protect,MU1_FLUSH flush){
 DWORD nt,i,old[2],tmp,changed=0;BYTE saved[3][5];int ok;
 if(!base||*(WORD*)base!=0x5a4d)return -1;nt=*(DWORD*)(base+0x3c);
 if(nt<0x40||nt>0x1000||*(DWORD*)(base+nt)!=0x4550||*(WORD*)(base+nt+4)!=0x14c||
    *(WORD*)(base+nt+24)!=0x10b||*(DWORD*)(base+nt+80)<=0x99000)return -1;
 /* Validate every site before changing any code. Accept an already-loaded ASI. */
 for(i=0;i<3;i++){
  BYTE*q=base+mu1_rva[i];
  if(!mu1_equal(q,mu1_before[i])&&!mu1_equal(q,mu1_after[i]))return -2;
  if(!mu1_equal(q,mu1_after[i]))changed=1;
  memcpy(saved[i],q,5);
 }
 if(!changed)return 1;
 if(!protect||!flush)return -3;
 /* Sites 2 and 3 share one page: protect/restore it only once. */
 if(!protect(base+0x87000,0x1000,0x40,&old[0]))return -3;
 if(!protect(base+0x98000,0x1000,0x40,&old[1])){protect(base+0x87000,0x1000,old[0],&tmp);return -3;}
 for(i=0;i<3;i++)memcpy(base+mu1_rva[i],mu1_after[i],5);
 ok=flush((HANDLE)(ULONG_PTR)0xffffffffUL,base+0x87730,0x9854b-0x87730);
 if(!ok){for(i=0;i<3;i++)memcpy(base+mu1_rva[i],saved[i],5);flush((HANDLE)(ULONG_PTR)0xffffffffUL,base+0x87730,0x9854b-0x87730);}
 if(!protect(base+0x98000,0x1000,old[1],&tmp))ok=0;
 if(!protect(base+0x87000,0x1000,old[0],&tmp))ok=0;
 return ok?1:-4;
}
static void mu1_install(void){HMODULE k;PFN_VirtualProtect protect;MU1_FLUSH flush;BYTE*base;int result;
 if(!pGetProcAddress&&!init_kernel()){append_line("MU1 mod resource patches unavailable: kernel API");return;}
 k=find_module("kernel32.dll");if(!k)return;
 protect=(PFN_VirtualProtect)pGetProcAddress(k,"VirtualProtect");
 flush=(MU1_FLUSH)pGetProcAddress(k,"FlushInstructionCache");
 base=*(BYTE**)((BYTE*)get_peb()+8);result=mu1_apply(base,protect,flush);
 if(result==1)append_line("MU1 integrated mod resource patches ready (3/3); external ASI not required");
 else append_line("MU1 mod resource patches not ready; unsupported image/signature or memory API failure");
}
