/* HD2 / 199.25.2: preserve the native browser check, supply the known HD
 * package's local compatibility tag in the synthetic Locator property.
 * This is NOT a content-integrity/anti-cheat system. Whole TOC SHA-256 pins
 * identify the supported resource indices; .data files/maps are not hashed.
 * Directory packets, matchmaking transport and native comparison are unchanged.
 */
static volatile DWORD g_hd2_check_state; /* 0 unchecked, 1 busy, 2 denied, 3 HD */
static DWORD g_hd2_reported;
typedef DWORD (STDCALL *HD2_FILENAME)(HMODULE,unsigned short*,DWORD);
static HD2_FILENAME g_hd2_filename;
/* HD3: kernel32.dll can export HeapAlloc etc. as NTDLL forwarder
 * strings. pe_getproc returns the raw export RVA and cannot resolve those.
 * Resolve every API used by this TOC-only code through GetProcAddress,
 * which correctly follows PE export forwarders. Keep existing shared
 * pHeapAlloc/pHeapFree/etc. untouched for the network/UI baseline. */
static PFN_GetProcessHeap g_hd3_process_heap;
static PFN_HeapAlloc g_hd3_heap_alloc;
static PFN_HeapFree g_hd3_heap_free;
static PFN_CloseHandle g_hd3_close_handle;
static PFN_CreateFileW g_hd3_create_file;
static PFN_ReadFile g_hd3_read_file;
static PFN_GetLastError g_hd3_get_error;
static int hd3_resolve_file_apis(void){
 HMODULE k=find_module("kernel32.dll");
 if(!k||!pGetProcAddress)return 0;
 g_hd3_process_heap=(PFN_GetProcessHeap)pGetProcAddress(k,"GetProcessHeap");
 g_hd3_heap_alloc=(PFN_HeapAlloc)pGetProcAddress(k,"HeapAlloc");
 g_hd3_heap_free=(PFN_HeapFree)pGetProcAddress(k,"HeapFree");
 g_hd3_close_handle=(PFN_CloseHandle)pGetProcAddress(k,"CloseHandle");
 g_hd3_create_file=(PFN_CreateFileW)pGetProcAddress(k,"CreateFileW");
 g_hd3_read_file=(PFN_ReadFile)pGetProcAddress(k,"ReadFile");
 g_hd3_get_error=(PFN_GetLastError)pGetProcAddress(k,"GetLastError");
 return g_hd3_process_heap&&g_hd3_heap_alloc&&g_hd3_heap_free&&
        g_hd3_close_handle&&g_hd3_create_file&&g_hd3_read_file&&g_hd3_get_error;
}
static const BYTE hd2_core_hash[32]={0xfa,0xee,0xd3,0x57,0x0a,0x0c,0xe4,0x23,0xd0,0xe5,0xa3,0x3e,0xe6,0x7a,0xe7,0xb3,0xf2,0x18,0x68,0x97,0x9f,0x67,0xd2,0x48,0xbe,0xe5,0x62,0x8b,0x59,0xf9,0x1d,0x17};
static const BYTE hd2_game_hash[32]={0xc3,0xb1,0x81,0x09,0x27,0x0c,0x26,0xcb,0xf1,0xbc,0xf7,0x67,0x8b,0xff,0x10,0x7a,0x74,0xb6,0xb0,0xbd,0xf6,0xe6,0xfc,0xcc,0x29,0xd8,0x58,0xb7,0x28,0x10,0x45,0x2c};
/* 1 exact, 0 absent, -1 unreadable or different. Read one extra byte so an
 * otherwise matching prefix with appended bytes cannot pass. */
static __declspec(noinline) int hd2_file(const unsigned short *path,DWORD size,const BYTE *expected){
 HANDLE f,heap;BYTE *buf,hash[32];DWORD got=0,total=0,err;int ok=0;
 f=g_hd3_create_file(path,0x80000000UL,1,0,3,0x80,0);
 if(f==(HANDLE)(ULONG_PTR)0xffffffffUL){err=g_hd3_get_error();return err==2||err==3?0:-1;}
 if(!f)return -1;
 heap=g_hd3_process_heap();if(!heap){g_hd3_close_handle(f);return -1;}buf=(BYTE*)g_hd3_heap_alloc(heap,0,size+1);
 if(!buf){g_hd3_close_handle(f);return -1;}
 while(total<size+1){
  got=0;if(!g_hd3_read_file(f,buf+total,size+1-total,&got,0)||got>size+1-total)goto done;
  if(!got)break;total+=got;
 }
 if(total==size){host_sha(buf,size,hash);ok=host_equal(hash,expected,32);}
 done:g_hd3_heap_free(heap,0,buf);g_hd3_close_handle(f);return ok?1:-1;
}
static void hd2_suffix(unsigned short *out,DWORD at,const char *s){while(*s)out[at++]=(unsigned char)*s++;out[at]=0;}
static __declspec(noinline) int hd2_known_indices(void){
 unsigned short path[520];DWORD n,at;int core,game;HMODULE k;
 if(!hd3_resolve_file_apis())return 0;
 if(!g_hd2_filename){k=find_module("kernel32.dll");if(k)g_hd2_filename=(HD2_FILENAME)pGetProcAddress(k,"GetModuleFileNameW");}
 if(!g_hd2_filename)return 0;
 m109_atomic_line("HD3 forwarded Windows file/heap APIs resolved safely");
 n=g_hd2_filename(0,path,520);if(!n||n>=470)return 0;
 for(at=n;at&&path[at-1]!='\\'&&path[at-1]!='/';--at){}if(!at)return 0;
 hd2_suffix(path,at,"Resources\\core.toc");core=hd2_file(path,77953,hd2_core_hash);
 hd2_suffix(path,at,"Resources\\game.toc");game=hd2_file(path,741815,hd2_game_hash);
 if(core==1&&game==1)return 1;
 /* Only fall back to Resources/base when neither root-level index exists. */
 if(core||game)return 0;
 hd2_suffix(path,at,"Resources\\base\\core.toc");core=hd2_file(path,77953,hd2_core_hash);
 hd2_suffix(path,at,"Resources\\base\\game.toc");game=hd2_file(path,741815,hd2_game_hash);
 return core==1&&game==1;
}
static __declspec(noinline) DWORD hd2_native_tag(void){
 DWORD base=g_fov_base,p,i;WORD tag;static const BYTE sig[]={0x66,0x8b,0x81,0x0e,0x01,0,0,0x66,0x33,0x81,0x0c,0x01,0,0,0x66,0x33,0x81,0x0a,0x01,0,0,0x66,0x33,0x81,0x08,0x01,0,0,0x0f,0xb7,0xc0,0xc3};
 if(!base||!guide72_range(base+0x279e10,sizeof(sig),0)||!guide72_range(base+0xe78c34,4,0))return 0xffffffffUL;
 for(i=0;i<sizeof(sig);i++)if(((BYTE*)(ULONG_PTR)(base+0x279e10))[i]!=sig[i])return 0xffffffffUL;
 p=*(DWORD*)(ULONG_PTR)(base+0xe78c34);
 if(!p||p>0xfffffef0UL||!guide72_range(p+0x108,8,0))return 0xffffffffUL;
 tag=*(WORD*)(ULONG_PTR)(p+0x108)^*(WORD*)(ULONG_PTR)(p+0x10a)^*(WORD*)(ULONG_PTR)(p+0x10c)^*(WORD*)(ULONG_PTR)(p+0x10e);
 return tag;
}
static __declspec(noinline) DWORD hd2_browser_compat(void){
 DWORD state;
 /* Restrict to the observed HD tag; no disk I/O for retail/unknown tags. */
 if(hd2_native_tag()!=0x0089UL)return 0xCBC0UL;
 state=g_hd2_check_state;
 if(state==0&&__sync_bool_compare_and_swap(&g_hd2_check_state,0,1)){
  state=hd2_known_indices()?3:2;__sync_lock_test_and_set(&g_hd2_check_state,state);
  m109_atomic_line(state==3?"HD2 exact HD UI 1.1.0 core/game TOCs verified":"HD2 HD tag seen but TOCs unavailable/different; legacy browser tag retained");
 }
 if(state!=3)return 0xCBC0UL;
 if(__sync_bool_compare_and_swap(&g_hd2_reported,0,1))m109_atomic_line("HD2 Locator property 10008208: CBC0 -> 0089; native browser comparison preserved");
 return 0x0089UL;
}
