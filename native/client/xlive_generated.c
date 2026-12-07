/* Shadowrun native xlive transport shim v0.85 diagnostic
   MENUHANG16: base.pws async-completion + scheduler caller diagnostic
   lineage compatibility: SR selector199.12 dedicated native population + capacity pin + native locator identity
   199.7 invariant: 10008207 is browser flags, not ping.
   199.7 invariant: 198.16 networking preserved; selector197 gameplay preserved.
   32-bit freestanding Windows DLL. No CRT/import libraries required.
   Purpose: prove Shadowrun can boot with our own identity/XNet semantics and
   pass its gameplay socket calls directly to Winsock.
*/
/* inherited baseline marker for regression tests: SR selector198.16 stable fast browser refresh */
#define SR_QUIET_HOTTRACE 1
#ifndef SR_COMPACT_TRACE
#define SR_COMPACT_TRACE 1
#endif
/* selector199.6: dedicated locator rows preserve the native dedicated-server property contract before the 199.5 safety guards are considered. */


typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned long DWORD;
typedef unsigned int UINT;
typedef int INT;
typedef int BOOL;
typedef long LONG;
typedef unsigned long ULONG_PTR;
typedef unsigned long long ULONGLONG;
typedef unsigned long long XUID;
typedef void* HANDLE;
typedef void* HMODULE;
typedef void* FARPROC;
typedef char CHAR;
typedef int SOCKET;

typedef struct { DWORD s_addr; } IN_ADDR;
typedef struct { short sin_family; WORD sin_port; IN_ADDR sin_addr; char sin_zero[8]; } SOCKADDR_IN;
typedef struct { BYTE ab[8]; } XNKID;
typedef struct { BYTE ab[16]; } XNKEY;
typedef struct { IN_ADDR ina; IN_ADDR inaOnline; WORD wPortOnline; BYTE abEnet[6]; BYTE abOnline[20]; } XNADDR;
typedef struct {
    BYTE bFlags;
    BYTE bReserved;
    WORD cProbesXmit;
    WORD cProbesRecv;
    WORD cbData;
    BYTE *pbData;
    WORD wRttMinInMsecs;
    WORD wRttMedInMsecs;
    DWORD dwUpBitsPerSec;
    DWORD dwDnBitsPerSec;
} XNQOSINFO_LITE;
typedef struct {
    DWORD cxnqos;
    DWORD cxnqosPending;
    XNQOSINFO_LITE axnqosinfo[8];
} XNQOS_LITE;
#define XNET_XNQOSINFO_COMPLETE 0x01
#define XNET_XNQOSINFO_TARGET_CONTACTED 0x02
#define XNET_XNQOSINFO_DATA_RECEIVED 0x08

typedef struct { DWORD InternalLow, InternalHigh, Offset, OffsetHigh, hEvent; } XOVERLAPPED_LITE;

#define EXPORT __declspec(dllexport)
#define STDCALL __attribute__((stdcall))
#define CDECL __attribute__((cdecl))
#define AF_INET 2
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define SOL_SOCKET 0xFFFF
#define SO_RCVTIMEO 0x1006
#define INVALID_SOCKET ((SOCKET)-1)
#define SOCKET_ERROR (-1)
#define XNET_CONNECT_STATUS_CONNECTED 2
#define XNET_GET_XNADDR_STATIC 0x04
#define XNET_GET_XNADDR_GATEWAY 0x20
#define XNET_GET_XNADDR_DNS 0x40
#define XNET_GET_XNADDR_ONLINE 0x80
#define ERROR_SUCCESS 0
#define ERROR_INVALID_PARAMETER 87
#define SIGNED_IN_TO_LIVE 2

/* ----- minimal PE/PEB loader helpers ----- */
typedef struct { WORD Length, MaximumLength; unsigned short *Buffer; } UNICODE_STRING_LITE;
typedef struct _LIST_ENTRY_LITE { struct _LIST_ENTRY_LITE *Flink, *Blink; } LIST_ENTRY_LITE;
typedef struct {
    BYTE pad0[0x18];
    void *DllBase;
    void *EntryPoint;
    DWORD SizeOfImage;
    UNICODE_STRING_LITE FullDllName;
    UNICODE_STRING_LITE BaseDllName;
} LDR_DATA_TABLE_ENTRY_LITE_FROM_MEMLINK;
typedef struct { DWORD Length; BYTE Initialized; void *SsHandle; LIST_ENTRY_LITE InLoadOrder; LIST_ENTRY_LITE InMemoryOrder; } PEB_LDR_DATA_LITE;
typedef struct { BYTE pad0[0x0C]; PEB_LDR_DATA_LITE *Ldr; } PEB_LITE;

typedef struct {
    WORD e_magic; BYTE pad[58]; LONG e_lfanew;
} DOS_HDR_LITE;
typedef struct {
    DWORD Signature; BYTE FileHeader[20]; WORD Magic; BYTE optPad[94]; DWORD ExportRVA; DWORD ExportSize;
} NT_HDR_EXPORT_LITE;
typedef struct {
    DWORD Characteristics, TimeDateStamp; WORD MajorVersion, MinorVersion;
    DWORD Name, Base, NumberOfFunctions, NumberOfNames;
    DWORD AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals;
} EXPORT_DIR_LITE;

static void *mem_zero(void *p, UINT n){ BYTE *b=(BYTE*)p; while(n--) *b++=0; return p; }
void *memcpy(void *dst,const void *src,UINT n){ BYTE*d=(BYTE*)dst; const BYTE*s=(const BYTE*)src; while(n--)*d++=*s++; return dst; }
static int ascii_eq_unicode_ci(const char *a, const UNICODE_STRING_LITE *u){
    UINT i=0,n=u->Length/2; if(!u->Buffer) return 0;
    while(a[i] && i<n){ char ac=a[i]; unsigned short wc=u->Buffer[i]; if(ac>='A'&&ac<='Z')ac+=32; if(wc>='A'&&wc<='Z')wc+=32; if((unsigned char)ac!=(unsigned char)wc)return 0; i++; }
    return a[i]==0 && i==n;
}
static PEB_LITE *get_peb(void){ PEB_LITE *p; __asm__("movl %%fs:0x30,%0":"=r"(p)); return p; }
static HMODULE find_module(const char *name){
    PEB_LITE *peb=get_peb(); if(!peb||!peb->Ldr)return 0;
    LIST_ENTRY_LITE *head=&peb->Ldr->InMemoryOrder, *it=head->Flink;
    while(it && it!=head){
        LDR_DATA_TABLE_ENTRY_LITE_FROM_MEMLINK *e=(LDR_DATA_TABLE_ENTRY_LITE_FROM_MEMLINK*)((BYTE*)it-8);
        if(ascii_eq_unicode_ci(name,&e->BaseDllName)) return (HMODULE)e->DllBase;
        it=it->Flink;
    }
    return 0;
}
static FARPROC pe_getproc(HMODULE mod,const char *name){
    BYTE *base=(BYTE*)mod; if(!base)return 0;
    DOS_HDR_LITE *dos=(DOS_HDR_LITE*)base; if(dos->e_magic!=0x5A4D)return 0;
    BYTE *ntp=base+dos->e_lfanew; if(*(DWORD*)ntp!=0x4550)return 0;
    /* PE32 optional header export directory lives at NT + 24 + 96 */
    DWORD *dd=(DWORD*)(ntp+24+96); DWORD er=dd[0]; if(!er)return 0;
    EXPORT_DIR_LITE *ed=(EXPORT_DIR_LITE*)(base+er);
    DWORD *names=(DWORD*)(base+ed->AddressOfNames); WORD *ords=(WORD*)(base+ed->AddressOfNameOrdinals); DWORD *funcs=(DWORD*)(base+ed->AddressOfFunctions);
    for(DWORD i=0;i<ed->NumberOfNames;i++){
        const char *s=(const char*)(base+names[i]); const char *a=s,*b=name; while(*a&&*b&&*a==*b){a++;b++;}
        if(!*a&&!*b) return (FARPROC)(base+funcs[ords[i]]);
    }
    return 0;
}

typedef HMODULE (STDCALL *PFN_LoadLibraryA)(const char*);
typedef FARPROC (STDCALL *PFN_GetProcAddress)(HMODULE,const char*);
typedef BOOL (STDCALL *PFN_VirtualProtect)(void*,DWORD,DWORD,DWORD*);
typedef struct { void *BaseAddress,*AllocationBase; DWORD AllocationProtect,RegionSize,State,Protect,Type; } MEMORY_BASIC_INFORMATION_LITE;
typedef DWORD (STDCALL *PFN_VirtualQuery)(const void*,MEMORY_BASIC_INFORMATION_LITE*,DWORD);
typedef void (STDCALL *PFN_OutputDebugStringA)(const char*);
typedef HANDLE (STDCALL *PFN_GetProcessHeap)(void);
typedef void* (STDCALL *PFN_HeapAlloc)(HANDLE,DWORD,UINT);
typedef BOOL (STDCALL *PFN_HeapFree)(HANDLE,DWORD,void*);
typedef HANDLE (STDCALL *PFN_CreateFileA)(const char*,DWORD,DWORD,void*,DWORD,DWORD,HANDLE);
typedef HANDLE (STDCALL *PFN_CreateFileW)(const unsigned short*,DWORD,DWORD,void*,DWORD,DWORD,HANDLE);
typedef BOOL (STDCALL *PFN_ReadFile)(HANDLE,void*,DWORD,DWORD*,void*);
typedef BOOL (STDCALL *PFN_ReadFileEx)(HANDLE,void*,DWORD,void*,void*);
typedef HANDLE (STDCALL *PFN_CreateFileMappingW)(HANDLE,void*,DWORD,DWORD,DWORD,const unsigned short*);
typedef BOOL (STDCALL *PFN_WriteFile)(HANDLE,const void*,DWORD,DWORD*,void*);
typedef DWORD (STDCALL *PFN_SetFilePointer)(HANDLE,LONG,LONG*,DWORD);
typedef BOOL (STDCALL *PFN_CloseHandle)(HANDLE);
typedef BOOL (STDCALL *PFN_SetEvent)(HANDLE);
typedef DWORD (STDCALL *PFN_GetCurrentProcessId)(void);
typedef DWORD (STDCALL *PFN_GetCurrentThreadId)(void);
typedef BOOL (STDCALL *PFN_GetOverlappedResult)(HANDLE,void*,DWORD*,BOOL);
typedef DWORD (STDCALL *PFN_GetTickCount)(void);
typedef DWORD (STDCALL *PFN_GetLastError)(void);
typedef void (STDCALL *PFN_SetLastError)(DWORD);
typedef BOOL (STDCALL *PFN_GetExitCodeThread)(HANDLE,DWORD*);
typedef DWORD (STDCALL *PFN_GetThreadId)(HANDLE);
typedef DWORD (STDCALL *PFN_GetPrivateProfileStringA)(const char*,const char*,const char*,char*,DWORD,const char*);
typedef HANDLE (STDCALL *PFN_CreateFileMappingA)(HANDLE,void*,DWORD,DWORD,DWORD,const char*);
typedef HANDLE (STDCALL *PFN_OpenFileMappingA)(DWORD,BOOL,const char*);
typedef void* (STDCALL *PFN_MapViewOfFile)(HANDLE,DWORD,DWORD,DWORD,UINT);
typedef BOOL (STDCALL *PFN_UnmapViewOfFile)(const void*);
typedef short (STDCALL *PFN_GetAsyncKeyState)(INT);
typedef HANDLE (STDCALL *PFN_CreateThread)(void*,DWORD,DWORD (STDCALL *)(void*),void*,DWORD,DWORD*);
typedef void (STDCALL *PFN_Sleep)(DWORD);
static PFN_LoadLibraryA pLoadLibraryA;
static PFN_GetProcAddress pGetProcAddress;
static PFN_VirtualProtect pVirtualProtect;
static PFN_VirtualQuery pVirtualQuery;
static PFN_OutputDebugStringA pOutputDebugStringA;
static PFN_GetProcessHeap pGetProcessHeap;
static PFN_HeapAlloc pHeapAlloc;
static PFN_HeapFree pHeapFree;
static PFN_CreateFileA pCreateFileA;
static PFN_CreateFileW pCreateFileW;
static PFN_ReadFile pReadFile;
static PFN_ReadFileEx pReadFileEx;
static PFN_CreateFileMappingW pCreateFileMappingW;
static PFN_WriteFile pWriteFile;
static PFN_SetFilePointer pSetFilePointer;
static PFN_CloseHandle pCloseHandle;
static PFN_SetEvent pSetEvent;
static PFN_GetCurrentProcessId pGetCurrentProcessId;
static PFN_GetCurrentThreadId pGetCurrentThreadId;
static PFN_GetOverlappedResult pGetOverlappedResult;
static PFN_GetTickCount pGetTickCount;
static PFN_GetLastError pGetLastError;
static PFN_SetLastError pSetLastError;
static PFN_GetExitCodeThread pGetExitCodeThread;
static PFN_GetThreadId pGetThreadId;
static PFN_GetPrivateProfileStringA pGetPrivateProfileStringA;
static PFN_CreateFileMappingA pCreateFileMappingA;
static PFN_OpenFileMappingA pOpenFileMappingA;
static PFN_MapViewOfFile pMapViewOfFile;
static PFN_UnmapViewOfFile pUnmapViewOfFile;
static PFN_GetAsyncKeyState pGetAsyncKeyState;
static PFN_CreateThread pCreateThread;
static PFN_Sleep pSleep;
static HMODULE ws2;

static int init_kernel(void){
    HMODULE k=find_module("kernel32.dll"); if(!k)return 0;
    pLoadLibraryA=(PFN_LoadLibraryA)pe_getproc(k,"LoadLibraryA");
    pGetProcAddress=(PFN_GetProcAddress)pe_getproc(k,"GetProcAddress");
    pVirtualProtect=(PFN_VirtualProtect)pe_getproc(k,"VirtualProtect");
    pVirtualQuery=pGetProcAddress?(PFN_VirtualQuery)pGetProcAddress(k,"VirtualQuery"):0;
    pOutputDebugStringA=(PFN_OutputDebugStringA)pe_getproc(k,"OutputDebugStringA");
    pGetProcessHeap=(PFN_GetProcessHeap)pe_getproc(k,"GetProcessHeap");
    pHeapAlloc=(PFN_HeapAlloc)pe_getproc(k,"HeapAlloc");
    pHeapFree=(PFN_HeapFree)pe_getproc(k,"HeapFree");
    pCreateFileA=(PFN_CreateFileA)pe_getproc(k,"CreateFileA");
    pCreateFileW=pGetProcAddress?(PFN_CreateFileW)pGetProcAddress(k,"CreateFileW"):0;
    pReadFile=pGetProcAddress?(PFN_ReadFile)pGetProcAddress(k,"ReadFile"):0;
    pReadFileEx=pGetProcAddress?(PFN_ReadFileEx)pGetProcAddress(k,"ReadFileEx"):0;
    pCreateFileMappingW=pGetProcAddress?(PFN_CreateFileMappingW)pGetProcAddress(k,"CreateFileMappingW"):0;
    pWriteFile=(PFN_WriteFile)pe_getproc(k,"WriteFile");
    pSetFilePointer=(PFN_SetFilePointer)pe_getproc(k,"SetFilePointer");
    pCloseHandle=(PFN_CloseHandle)pe_getproc(k,"CloseHandle");
    pSetEvent=(PFN_SetEvent)pe_getproc(k,"SetEvent");
    pGetCurrentProcessId=(PFN_GetCurrentProcessId)pe_getproc(k,"GetCurrentProcessId");
    pGetCurrentThreadId=pGetProcAddress?(PFN_GetCurrentThreadId)pGetProcAddress(k,"GetCurrentThreadId"):0;
    pGetOverlappedResult=pGetProcAddress?(PFN_GetOverlappedResult)pGetProcAddress(k,"GetOverlappedResult"):0;
    pGetTickCount=(PFN_GetTickCount)pe_getproc(k,"GetTickCount");
    pGetLastError=pGetProcAddress?(PFN_GetLastError)pGetProcAddress(k,"GetLastError"):0;
    pSetLastError=pGetProcAddress?(PFN_SetLastError)pGetProcAddress(k,"SetLastError"):0;
    pGetExitCodeThread=pGetProcAddress?(PFN_GetExitCodeThread)pGetProcAddress(k,"GetExitCodeThread"):0;
    pGetThreadId=pGetProcAddress?(PFN_GetThreadId)pGetProcAddress(k,"GetThreadId"):0;
    /* Use the real loader for this new selector135 dependency so a forwarded
       kernel32 export is resolved safely (the tiny PE parser does not chase
       export forwarder strings). */
    pGetPrivateProfileStringA=pGetProcAddress?(PFN_GetPrivateProfileStringA)pGetProcAddress(k,"GetPrivateProfileStringA"):0;
    pCreateFileMappingA=pGetProcAddress?(PFN_CreateFileMappingA)pGetProcAddress(k,"CreateFileMappingA"):0;
    pOpenFileMappingA=pGetProcAddress?(PFN_OpenFileMappingA)pGetProcAddress(k,"OpenFileMappingA"):0;
    pMapViewOfFile=pGetProcAddress?(PFN_MapViewOfFile)pGetProcAddress(k,"MapViewOfFile"):0;
    pUnmapViewOfFile=pGetProcAddress?(PFN_UnmapViewOfFile)pGetProcAddress(k,"UnmapViewOfFile"):0;
    pCreateThread=pGetProcAddress?(PFN_CreateThread)pGetProcAddress(k,"CreateThread"):0;
    pSleep=pGetProcAddress?(PFN_Sleep)pGetProcAddress(k,"Sleep"):0;
    return pLoadLibraryA&&pGetProcAddress;
}
static FARPROC wsproc(const char *n){ if(!pLoadLibraryA&&!init_kernel())return 0; if(!ws2)ws2=pLoadLibraryA("ws2_32.dll"); return ws2?pGetProcAddress(ws2,n):0; }
static void dbg(const char *s){ if(!pOutputDebugStringA)init_kernel(); if(pOutputDebugStringA)pOutputDebugStringA(s); }
static DWORD slen(const char *s){ DWORD n=0; while(s&&s[n])n++; return n; }
static int streq(const char *a,const char *b){
    while(*a && *b && *a==*b){a++;b++;}
    return *a==0 && *b==0;
}
static int trace_is_hot(const char *name){
    /* These are called continuously during normal rendering/gameplay.  Logging
       them with open/seek/write/close on every invocation materially changes
       frame timing, so 0.1s keeps them out of the disk trace. */
    return streq(name,"XLiveInput") ||
           streq(name,"XLiveRender") ||
           streq(name,"XLivePreTranslateMessage") ||
           streq(name,"XNotifyGetNext") ||
           streq(name,"XOnlineGetNatType") ||
           streq(name,"XNetQosServiceLookup") ||
           streq(name,"XNetQosServiceLookup_OK") ||
           streq(name,"XUserGetXUID") ||
           streq(name,"XUserSetContextEx") ||
           streq(name,"XSocketHTONS");
}
#include "player_trace_cleanup.inc"
static void trace_write(const char *s){(void)s;}
static int trace_prefix(const char *s,const char *prefix){while(*prefix)if(*s++!=*prefix++)return 0;return 1;}
static int trace_keep(const char *s){
 return s&&(trace_prefix(s,"TK4 ")||trace_prefix(s,"TOL2 ")||trace_prefix(s,"PBW1 ")||trace_prefix(s,"PBW2 ")||trace_prefix(s,"PA2 ")||trace_prefix(s,"ND1 ")||trace_prefix(s,"CJ1 ")||trace_prefix(s,"JIP1 ")||trace_prefix(s,"JIP2 ")||trace_prefix(s,"JIP3 ")||trace_prefix(s,"JIP4 ")||trace_prefix(s,"HC1 ")||trace_prefix(s,"LJ1 ")||trace_prefix(s,"LJ2 ")||trace_prefix(s,"M109EXEC")||
 trace_prefix(s,"TJ1 ")||trace_prefix(s,"RR1 ")||trace_prefix(s,"SB1 ")||trace_prefix(s,"WSG1 ")||trace_prefix(s,"MP1a ")||trace_prefix(s,"MP1 PURCHASE")||trace_prefix(s,"PF1 ")||
 trace_prefix(s,"WD1 DROP")||trace_prefix(s,"WD1 OVERFLOW")||trace_prefix(s,"GU3 ")||
 trace_prefix(s,"WD13 DISABLED")||trace_prefix(s,"WD13 ROLLBACK_WARNING")||
 trace_prefix(s,"WD13 INSTALLED")||trace_prefix(s,"WD14 INSTALLED")||trace_prefix(s,"WD14 DISABLED"));
}
/* Legacy fragment logging is disabled in the live build. Only complete,
 * selected lines reach disk; no partial account, payload or UI dumps. */
static void append_text(const char *s){if(!SR_COMPACT_TRACE)trace_write(s);}
static void append_line(const char *s){
 char b[900];DWORD i=0;if(!s||(SR_COMPACT_TRACE&&!trace_keep(s)))return;
 while(s[i]&&i<896){b[i]=s[i];i++;}b[i++]='\r';b[i++]='\n';b[i]=0;trace_write(b);
}
static void u32hex(char *out,DWORD v){ static const char h[]="0123456789ABCDEF"; out[0]='0'; out[1]='x'; for(int i=0;i<8;i++) out[2+i]=h[(v>>(28-4*i))&15]; out[10]=0; }
static void u16dec(char *out,WORD v){ char t[6]; int n=0,p=0; unsigned x=v; do{t[n++]=(char)('0'+x%10);x/=10;}while(x&&n<5); while(n)out[p++]=t[--n]; out[p]=0; }
static void u32dec(char *out,DWORD v){ char t[11]; int n=0,p=0; unsigned long x=v; do{t[n++]=(char)('0'+x%10);x/=10;}while(x&&n<10); while(n)out[p++]=t[--n]; out[p]=0; }

 #include "network_diag1.inc"

/* ----- MENUHANG12: post-startup timing diagnostic -----
   Starts its epoch when opening_en_us.bik closes.  Keep the trace deliberately
   light: the previous baseline emitted dozens of XUserSetPropertyEx lines, and
   append_text opens/seeks/writes/closes the file for every fragment.  That
   diagnostic I/O itself is a plausible contributor to the visible startup
   pause, so this branch aggregates the property burst instead. */
static DWORD g_mh12_active;
static DWORD g_mh12_epoch;
static DWORD g_mh12_last_event;
static DWORD g_mh12_last_heartbeat;
static DWORD g_mh12_render_count;
static DWORD g_mh12_input_count;
static DWORD g_mh12_prop_count;
static DWORD g_mh12_prop_first;
static DWORD g_mh12_prop_last;
static DWORD g_mh12_f10_down;
static DWORD g_mh19_stop;
static void mh21_dump(void);
static void mh21_poll(void);
static void mh24_dump(void);
static void mh24_poll(void);
static int mh20_readable_protect(DWORD pr);

static DWORD mh12_now(void){ if(!pGetTickCount)init_kernel(); return pGetTickCount?pGetTickCount():0; }
static int mh12_in_window(DWORD now){ return g_mh12_active && (DWORD)(now-g_mh12_epoch)<=60000UL; }
static void mh12_event(const char *kind,const char *name){
    DWORD now=mh12_now(),t,gap;char a[16],b[16];
    if(!mh12_in_window(now))return;
    t=now-g_mh12_epoch;gap=now-g_mh12_last_event;g_mh12_last_event=now;
    u32dec(a,t);u32dec(b,gap);
    append_text("MENU12 ");append_text(kind);append_text(" t_ms=");append_text(a);append_text(" gap_ms=");append_text(b);append_text(" name=");append_line(name?name:"");
}
static void mh12_property_note(void){
    DWORD now=mh12_now();char a[16];
    if(!mh12_in_window(now))return;
    if(!g_mh12_prop_count){g_mh12_prop_first=now;u32dec(a,now-g_mh12_epoch);append_text("MENU12 PROP_BATCH_BEGIN t_ms=");append_line(a);}
    g_mh12_prop_count++;g_mh12_prop_last=now;
}
static void mh12_property_flush(const char *why){
    DWORD now=mh12_now();char a[16],b[16],c[16];
    if(!g_mh12_prop_count)return;
    u32dec(a,g_mh12_prop_count);u32dec(b,g_mh12_prop_last-g_mh12_prop_first);u32dec(c,now-g_mh12_epoch);
    append_text("MENU12 PROP_BATCH_END t_ms=");append_text(c);append_text(" count=");append_text(a);append_text(" span_ms=");append_text(b);append_text(" at=");append_line(why?why:"");
    g_mh12_prop_count=0;g_mh12_prop_first=0;g_mh12_prop_last=0;
}
static void mh25_poll(void);
static void mh25_capture_final(void);
static void mh25_dump(void);
static void guide58_hotkey_poll(void);

static void mh12_heartbeat(int render){
    DWORD now=mh12_now(),down=0;char a[16],b[16],c[16];
    if(!mh12_in_window(now))return;
    if(render)g_mh12_render_count++;else g_mh12_input_count++;
    if(pGetAsyncKeyState)down=(pGetAsyncKeyState(0x79)&0x8000)?1:0; /* F10 user-visible menu marker */
    mh25_poll();
    if(down&&!g_mh12_f10_down){u32dec(a,now-g_mh12_epoch);append_text("MENU12 USER_MARK_F10 t_ms=");append_line(a);if(!SR_COMPACT_TRACE){mh25_poll();mh25_capture_final();mh25_dump();}else append_line("ND1 MARK F10 (see adjacent monotonic timestamps)");}
    g_mh12_f10_down=down;
    /* Trace 14 intentionally emits no periodic heartbeat lines before F10. */
}

static DWORD mh14_caller_rva(void *ret);
static DWORD ct_title_base(void);
static void ct_dump_code_n(const char *tag,DWORD addr,DWORD bytes);


/* ----- MENUTITLE24: passive Press Start owner/state timeline -----
   Trace 23 found the real metadata headers used by the title object:
     RVA B0DCFC -> txt_PressStart
     RVA B0DCD8 -> txt_PressStartPC
     RVA B0DCA4 -> txt_PressStartPCpanorama
   The constructor at RVA 0x00028920 stores its 'this' pointer to global
   Shadowrun.exe RVA 0x00DE1ACC before binding those elements into fields
   +0x54/+0x58/+0x5C.  Do not patch that constructor.  Poll the retail global
   from XLiveRender/XLiveInput, buffer sparse snapshots in RAM, and dump only
   on F10.  This lets us see whether the title object/elements are created late
   or whether an already-created object changes state near the visible frame. */
#define MH24_MAX 160
#define MH24_TITLE_GLOBAL_RVA 0x00DE1ACCUL
#define MH24_SCENE_GLOBAL_RVA 0x00DB63D8UL
#define MH24_INPUTMODE_RVA 0x00E68CF8UL
#define MH24_FLAGS_BASE_RVA 0x00DB63E8UL

typedef struct {
    DWORD tick,reason,obj,vtable,p04,p1c,p20,p48,p4c;
    DWORD p54,p58,p5c,p60,p64,p68,p6c,p70,p74;
    DWORD b34,b50,b75,scene,inputmode,flags0,flags1;
    DWORD h54,h58,h5c;
} MH24_SNAP;
static MH24_SNAP g_mh24[MH24_MAX];
static DWORD g_mh24_count,g_mh24_overflow,g_mh24_last_periodic,g_mh24_have_last;
static MH24_SNAP g_mh24_last;
static int mh24_safe(DWORD addr,DWORD bytes){
    MEMORY_BASIC_INFORMATION_LITE m;DWORD lo,hi;if(!addr||!pVirtualQuery)return 0;
    if(!pVirtualQuery((void*)(ULONG_PTR)addr,&m,sizeof(m)))return 0;
    if(m.State!=0x1000UL||!mh20_readable_protect(m.Protect))return 0;
    lo=(DWORD)(ULONG_PTR)m.BaseAddress;hi=lo+m.RegionSize;
    return addr>=lo && bytes<=hi-addr;
}
#include "guide72.inc"
#include "dwarf_essence.inc"
static int host_patch_asset(DWORD buffer,DWORD size);
static DWORD host_filter(char*,DWORD,void*,INT*);
static int cn_wire(char*,DWORD,void*,INT*);
static int cn_lan_out(DWORD,SOCKADDR_IN*);
static int cn_lan_in(SOCKADDR_IN*);
static void cn_lan_invalidate(void);
static void host_session_start(const BYTE*);
static void host_session_reset(void);
static void rules_install(void);
static void rules_poll(void);
static void score_pump(void);
static void score_install(DWORD);
static void round_clock_install(DWORD);
static void rules_refresh_models(void);
static void rules_guest_end(HANDLE);
static int dedicated_guest_delete(HANDLE);
static void rules_guest_begin(DWORD,const BYTE*,HANDLE);
static void rules_epoch_start(void);
static void rules_epoch_end(void);
static void host_client_cancel(void);
static void host_browser_flags(DWORD);
static void srd_directory_heartbeat_tick(void);
static void srd_heartbeat_worker_start(void);
static int host_admit_members(DWORD,const XUID*);
static void host_forget_members(DWORD,const XUID*);
static int CDECL mi_patch_asset(DWORD buffer,DWORD size);
static int CDECL menu_patch_asset(DWORD buffer,DWORD size);
static void CDECL menu_probe_asset(DWORD buffer,DWORD size);
static DWORD g_br1_installed;
static int sb1_patch_asset(DWORD buffer,DWORD size);
static int hd1_patch_asset(DWORD buffer,DWORD size);
static DWORD hd2_browser_compat(void);
#include "fov1.inc"
#include "menu1.inc"
#include "host1_ui.inc"
#include "hd1.inc"
#include "browser_asset1.inc"
#include "fire2.inc"
#include "fire1.inc"
#include "jump2.inc"
#include "jump1.inc"
#include "gust1.inc"
#include "gust2.inc"
#include "gust4.inc"
#include "chat_local1_state.inc"
static void ga1_observe(DWORD human);
static void score_sample(DWORD,DWORD);
#include "kbm1.inc"
#include "kbm2.inc"
#include "kbm4_hud.inc"
#include "kbm5_native_hud.inc"
#include "matchinfo1.inc"
static void mp1_frame(void);
#include "chat_display1.inc"
#include "chat_local1.inc"
#include "chat_visual.inc"
#include "kbm25_menu.inc"
#include "multiplayer1.inc"
#include "death_audio.inc"

#include "weapon_event_batch.inc"
#include "weapon_slot_guard1.inc"
#include "turn_jitter1.inc"

static DWORD mh24_hash(DWORD addr){
    DWORD i,h=2166136261UL;if(!mh24_safe(addr,0x80))return 0;
    for(i=0;i<0x80;i++){h^=((BYTE*)(ULONG_PTR)addr)[i];h*=16777619UL;}return h;
}
static void mh24_capture(MH24_SNAP *q,DWORD reason){
    DWORD base=ct_title_base(),o=0;BYTE *p;if(!q){return;}mem_zero(q,sizeof(*q));
    q->tick=mh12_now();q->reason=reason;if(!base)return;
    if(mh24_safe(base+MH24_TITLE_GLOBAL_RVA,4))o=*(DWORD*)(ULONG_PTR)(base+MH24_TITLE_GLOBAL_RVA);
    q->obj=o;
    if(mh24_safe(base+MH24_SCENE_GLOBAL_RVA,4))q->scene=*(DWORD*)(ULONG_PTR)(base+MH24_SCENE_GLOBAL_RVA);
    if(mh24_safe(base+MH24_INPUTMODE_RVA,1))q->inputmode=*(BYTE*)(ULONG_PTR)(base+MH24_INPUTMODE_RVA);
    if(mh24_safe(base+MH24_FLAGS_BASE_RVA,8)){q->flags0=*(DWORD*)(ULONG_PTR)(base+MH24_FLAGS_BASE_RVA);q->flags1=*(DWORD*)(ULONG_PTR)(base+MH24_FLAGS_BASE_RVA+4);}
    if(!mh24_safe(o,0x90))return;p=(BYTE*)(ULONG_PTR)o;
    q->vtable=*(DWORD*)(p+0x00);q->p04=*(DWORD*)(p+0x04);q->p1c=*(DWORD*)(p+0x1c);q->p20=*(DWORD*)(p+0x20);
    q->b34=p[0x34];q->p48=*(DWORD*)(p+0x48);q->p4c=*(DWORD*)(p+0x4c);q->b50=p[0x50];
    q->p54=*(DWORD*)(p+0x54);q->p58=*(DWORD*)(p+0x58);q->p5c=*(DWORD*)(p+0x5c);q->p60=*(DWORD*)(p+0x60);q->p64=*(DWORD*)(p+0x64);
    q->p68=*(DWORD*)(p+0x68);q->p6c=*(DWORD*)(p+0x6c);q->p70=*(DWORD*)(p+0x70);q->p74=*(DWORD*)(p+0x74);q->b75=p[0x75];
    q->h54=mh24_hash(q->p54);q->h58=mh24_hash(q->p58);q->h5c=mh24_hash(q->p5c);
}
static int mh24_core_diff(const MH24_SNAP*a,const MH24_SNAP*b){
    if(!a||!b)return 1;
    return a->obj!=b->obj||a->p04!=b->p04||a->p1c!=b->p1c||a->p20!=b->p20||
           a->b34!=b->b34||a->p48!=b->p48||a->p4c!=b->p4c||a->b50!=b->b50||
           a->p54!=b->p54||a->p58!=b->p58||a->p5c!=b->p5c||a->p60!=b->p60||a->p64!=b->p64||
           a->p68!=b->p68||a->p6c!=b->p6c||a->p70!=b->p70||a->p74!=b->p74||a->b75!=b->b75||
           a->scene!=b->scene||a->inputmode!=b->inputmode||a->flags0!=b->flags0||a->flags1!=b->flags1;
}
static void mh24_poll(void){
    MH24_SNAP q;DWORD now;if(!g_mh12_active)return;now=mh12_now();if(!mh12_in_window(now))return;
    mh24_capture(&q,0);
    if(!g_mh24_have_last||mh24_core_diff(&q,&g_mh24_last))q.reason=1;
    else if(!g_mh24_last_periodic||(DWORD)(now-g_mh24_last_periodic)>=250UL)q.reason=2;
    else return;
    if(q.reason==2)g_mh24_last_periodic=now;
    if(g_mh24_count<MH24_MAX)g_mh24[g_mh24_count++]=q;else g_mh24_overflow++;
    g_mh24_last=q;g_mh24_have_last=1;
}
static void mh24_dump(void){
    DWORD i;char a[16],b[16],c[16],d[16];
    u32dec(a,g_mh24_count);u32dec(b,g_mh24_overflow);append_text("MENU24 SNAP_DUMP count=");append_text(a);append_text(" overflow=");append_line(b);
    for(i=0;i<g_mh24_count;i++){
        MH24_SNAP*q=&g_mh24[i];u32dec(a,i);u32dec(b,(q->tick>=g_mh12_epoch)?q->tick-g_mh12_epoch:0);u32dec(c,q->reason);
        append_text("MENU24 SNAP idx=");append_text(a);append_text(" t_ms=");append_text(b);append_text(" reason=");append_text(c);
        u32hex(a,q->obj);append_text(" obj=");append_text(a);u32hex(a,q->vtable);append_text(" vt=");append_text(a);
        u32hex(a,q->p04);append_text(" p04=");append_text(a);u32hex(a,q->p1c);append_text(" p1c=");append_text(a);u32hex(a,q->p20);append_text(" p20=");append_text(a);
        u32dec(a,q->b34);append_text(" b34=");append_text(a);u32hex(a,q->p48);append_text(" p48=");append_text(a);u32hex(a,q->p4c);append_text(" p4c=");append_text(a);u32dec(a,q->b50);append_text(" b50=");append_text(a);
        u32hex(a,q->p54);append_text(" p54=");append_text(a);u32hex(a,q->p58);append_text(" p58=");append_text(a);u32hex(a,q->p5c);append_text(" p5c=");append_text(a);
        u32hex(a,q->p60);append_text(" p60=");append_text(a);u32hex(a,q->p64);append_text(" p64=");append_text(a);u32hex(a,q->p68);append_text(" p68=");append_text(a);u32hex(a,q->p6c);append_text(" p6c=");append_text(a);u32hex(a,q->p70);append_text(" p70=");append_text(a);u32hex(a,q->p74);append_text(" p74=");append_text(a);u32dec(a,q->b75);append_text(" b75=");append_text(a);
        u32hex(a,q->scene);append_text(" scene=");append_text(a);u32dec(a,q->inputmode);append_text(" inputmode=");append_text(a);u32hex(a,q->flags0);append_text(" flags0=");append_text(a);u32hex(a,q->flags1);append_text(" flags1=");append_text(a);
        u32hex(a,q->h54);append_text(" h54=");append_text(a);u32hex(a,q->h58);append_text(" h58=");append_text(a);u32hex(a,q->h5c);append_text(" h5c=");append_line(a);
    }
    {DWORD base=ct_title_base();if(base){ct_dump_code_n("MENU24_TITLE_CTOR",base+0x00028920UL,0x1C0);ct_dump_code_n("MENU24_TITLE_UPDATE",base+0x00028E60UL,0x120);}}
    append_line("MENU24 DUMP_END");
}


/* ----- MENUTITLE40: PRESS ANY KEY structural visibility-gate trace -----
   Trace 39 proved stage(parent)+2 resolves to real pulse-related XUI objects,
   but their +0x14 float animates continuously from t=0 and exhausted the
   event buffer by ~4.25s.  Trace 40 deliberately ignores only +0x14 and
   watches the full first 0x180 bytes of three related object layers:
     kind 0 = known txt_PressStart* parent object
     kind 1 = stage(parent)+2 pulse child object
     kind 2 = object pointer stored at pulse child +0x28
   This preserves structural/visibility changes through the full title intro
   without letting the continuous pulse alpha consume the buffer.  Passive
   memory reads only after the one-time retail handle resolution; no writes. */
#define MH40_ITEMS 3
#define MH40_KINDS 3
#define MH40_BLOCKS 12
#define MH40_DWORDS 8
#define MH40_MAX_EVENTS 1536
#define MH40_ROOT_GLOBAL_RVA 0x015871C4UL
typedef DWORD (STDCALL *MH40_STAGE_FN)(DWORD,DWORD*);
typedef DWORD (STDCALL *MH40_INTERNAL_FN)(DWORD,DWORD);
typedef struct { DWORD tick,which,kind,block,ptr,d[MH40_DWORDS]; } MH40_EVENT;
static MH40_EVENT g_mh40_ev[MH40_MAX_EVENTS];
static DWORD g_mh40_count,g_mh40_overflow,g_mh40_init,g_mh40_dumped;
static DWORD g_mh40_owner,g_mh40_root;
static DWORD g_mh40_h0[MH40_ITEMS],g_mh40_h1[MH40_ITEMS],g_mh40_child[MH40_ITEMS];
static DWORD g_mh40_ptr[MH40_ITEMS][MH40_KINDS];
static DWORD g_mh40_last[MH40_ITEMS][MH40_KINDS][MH40_BLOCKS][MH40_DWORDS];
static BYTE g_mh40_have[MH40_ITEMS][MH40_KINDS][MH40_BLOCKS];
static int mh40_block_changed(DWORD w,DWORD k,DWORD b,const DWORD*d){DWORD i;if(w>=MH40_ITEMS||k>=MH40_KINDS||b>=MH40_BLOCKS||!d)return 0;if(!g_mh40_have[w][k][b])return 1;for(i=0;i<MH40_DWORDS;i++){if(b==0&&i==5)continue;if(g_mh40_last[w][k][b][i]!=d[i])return 1;}return 0;}
static void mh40_store(DWORD w,DWORD k,DWORD b,const DWORD*d){DWORD i;if(w>=MH40_ITEMS||k>=MH40_KINDS||b>=MH40_BLOCKS||!d)return;for(i=0;i<MH40_DWORDS;i++)g_mh40_last[w][k][b][i]=d[i];g_mh40_have[w][k][b]=1;}
static void mh40_record(DWORD w,DWORD k,DWORD b,DWORD now,DWORD ptr,const DWORD*d){DWORD i;if(g_mh40_count<MH40_MAX_EVENTS){MH40_EVENT*e=&g_mh40_ev[g_mh40_count++];e->tick=now;e->which=w;e->kind=k;e->block=b;e->ptr=ptr;for(i=0;i<MH40_DWORDS;i++)e->d[i]=d[i];}else g_mh40_overflow++;}
static void mh40_init_once(void){
    DWORD base=ct_title_base(),o=0,root=0,i;BYTE*p;MH40_STAGE_FN stage;MH40_INTERNAL_FN intern;
    if(g_mh40_init||!g_mh12_active||!base)return;
    if(mh24_safe(base+MH24_TITLE_GLOBAL_RVA,4))o=*(DWORD*)(ULONG_PTR)(base+MH24_TITLE_GLOBAL_RVA);
    if(mh24_safe(base+MH40_ROOT_GLOBAL_RVA,4))root=*(DWORD*)(ULONG_PTR)(base+MH40_ROOT_GLOBAL_RVA);
    if(!mh24_safe(o,0x80)||!root)return;
    g_mh40_owner=o;g_mh40_root=root;p=(BYTE*)(ULONG_PTR)o;
    g_mh40_h0[0]=*(DWORD*)(p+0x54);g_mh40_h0[1]=*(DWORD*)(p+0x58);g_mh40_h0[2]=*(DWORD*)(p+0x5C);
    stage=(MH40_STAGE_FN)(ULONG_PTR)(base+0x00782E9BUL);intern=(MH40_INTERNAL_FN)(ULONG_PTR)(base+0x00780311UL);
    for(i=0;i<MH40_ITEMS;i++){
        DWORD out=0,c=0,pp=0,cp=0,tp=0,h=g_mh40_h0[i];if(!h)continue;
        if(stage(h,&out)==0)g_mh40_h1[i]=out;
        pp=intern(h,root);if(mh24_safe(pp,0x180))g_mh40_ptr[i][0]=pp;
        if(out)c=out+2UL;g_mh40_child[i]=c;
        if(c)cp=intern(c,root);if(mh24_safe(cp,0x180))g_mh40_ptr[i][1]=cp;
        if(mh24_safe(cp+0x28,4))tp=*(DWORD*)(ULONG_PTR)(cp+0x28UL);if(mh24_safe(tp,0x180))g_mh40_ptr[i][2]=tp;
    }
    g_mh40_init=1;
}

/* ----- MENUTITLE42: post-writer PRESS ANY KEY alpha clamp candidate -----
   Trace 41 proved retail XUI writes the PC/panorama parent +0x14 alpha every
   frame at 0x00F07BC7 (FSTP dword ptr [EDI]), including repeated 0.0 writes
   before the normal ~7.0 s fade. Candidate 32 wrote too early and lost the
   race to that retail writer. Candidate 42 reuses the narrow write trap, but
   after the retail instruction completes (single-step) it overwrites only the
   two PC/panorama +0x14 destinations with 1.0f. The trap arms at 250 ms. */
#define MH41_MAX 8
typedef struct MH41_EXCEPTION_RECORD { DWORD code,flags; struct MH41_EXCEPTION_RECORD *nested; void *address; DWORD count; ULONG_PTR info[15]; } MH41_EXCEPTION_RECORD;
typedef struct { MH41_EXCEPTION_RECORD *record; void *context; } MH41_EXCEPTION_POINTERS;
typedef struct { DWORD ContextFlags,Dr0,Dr1,Dr2,Dr3,Dr6,Dr7; DWORD FloatSave[28]; DWORD SegGs,SegFs,SegEs,SegDs; DWORD Edi,Esi,Ebx,Edx,Ecx,Eax; DWORD Ebp,Eip,SegCs,EFlags,Esp,SegSs; } MH41_CONTEXT32;
typedef LONG (STDCALL *MH41_VEH)(MH41_EXCEPTION_POINTERS*);


/* ----- GUIDE58: short, explicit XUI dispatcher capture -----
   Trace 57 proved xuiscenes\shell\images\key.png is the live Home/GUIDE
   asset, but its whole-process memory scan was unsafe. GUIDE58 returns to the
   already-proven generic XUI dispatcher at Shadowrun.exe RVA 0x00009920 used
   by MENU45. F9 arms this single code breakpoint for four seconds. Press the
   Home/GUIDE key during that window. We record only the dispatcher stack/event
   structure (including the XUI sender handle) and automatically restore the
   original byte. No heap walk, no XUI write, no title timing change. */
#define GUIDE58_MAX_HITS 128
typedef struct {
    DWORD tick,caller,ecx,evt,msg,subp,subcode,sender;
    DWORD ev[8],sub[8];
} GUIDE58_HIT;
static GUIDE58_HIT g_guide58_hit[GUIDE58_MAX_HITS];
static volatile DWORD g_guide58_count,g_guide58_overflow,g_guide58_installed,g_guide58_init;
static volatile DWORD g_guide58_active,g_guide58_pending,g_guide58_code_live,g_guide58_f9_down;
static DWORD g_guide58_dispatch,g_guide58_orig,g_guide58_arm_tick;
static int guide58_write_byte(DWORD a,BYTE v){DWORD old=0,tmp=0;if(!a||!pVirtualProtect)return 0;if(!pVirtualProtect((void*)(ULONG_PTR)a,1,0x40,&old))return 0;*(volatile BYTE*)(ULONG_PTR)a=v;pVirtualProtect((void*)(ULONG_PTR)a,1,old,&tmp);return 1;}
static void guide58_init_once(void){DWORD base=ct_title_base();if(g_guide58_init||!base)return;g_guide58_dispatch=base+0x00009920UL;if(!mh24_safe(g_guide58_dispatch,1))return;g_guide58_orig=*(BYTE*)(ULONG_PTR)g_guide58_dispatch;if(g_guide58_orig==0xCC)return;g_guide58_init=1;}
static void guide58_disarm(void){if(g_guide58_code_live){guide58_write_byte(g_guide58_dispatch,(BYTE)g_guide58_orig);g_guide58_code_live=0;}g_guide58_active=0;}
static void guide58_dump(void){DWORD i,j;char a[16],b[16],c[16],d[16];guide58_disarm();u32dec(a,g_guide58_count);u32dec(b,g_guide58_overflow);u32hex(c,g_guide58_dispatch);append_text("GUIDE58 DUMP count=");append_text(a);append_text(" overflow=");append_text(b);append_text(" dispatcher=");append_line(c);for(i=0;i<g_guide58_count;i++){GUIDE58_HIT*h=&g_guide58_hit[i];u32dec(a,i);u32hex(b,h->caller);u32hex(c,h->msg);u32hex(d,h->sender);append_text("GUIDE58 HIT idx=");append_text(a);append_text(" caller=");append_text(b);append_text(" msg=");append_text(c);append_text(" sender=");append_text(d);u32hex(a,h->subcode);append_text(" subcode=");append_text(a);u32hex(a,h->ecx);append_text(" ecx=");append_line(a);append_text("GUIDE58 EV idx=");u32dec(a,i);append_text(a);for(j=0;j<8;j++){u32hex(a,h->ev[j]);append_text(" ");append_text(a);}append_line("");if(h->subp){append_text("GUIDE58 SUB idx=");u32dec(a,i);append_text(a);for(j=0;j<8;j++){u32hex(a,h->sub[j]);append_text(" ");append_text(a);}append_line("");}}append_line("GUIDE58 DUMP_END");}
static void guide58_arm(void){char a[16];guide58_init_once();if(!g_guide58_init){append_line("GUIDE58 ARM_FAILED dispatcher unavailable");return;}guide58_disarm();g_guide58_count=0;g_guide58_overflow=0;g_guide58_pending=0;g_guide58_arm_tick=mh12_now();g_guide58_active=1;if(guide58_write_byte(g_guide58_dispatch,0xCC)){g_guide58_code_live=1;u32hex(a,g_guide58_dispatch);append_text("GUIDE58 ARMED 4000ms dispatcher=");append_line(a);append_line("GUIDE58 press HOME/GUIDE now");}else{g_guide58_active=0;append_line("GUIDE58 ARM_FAILED write");}}
static LONG STDCALL guide58_exception(MH41_EXCEPTION_POINTERS *ep){MH41_CONTEXT32*c;DWORD code,a,evt=0,msg=0,subp=0,subcode=0,sender=0,i;if(!ep||!ep->record||!ep->context)return 0;c=(MH41_CONTEXT32*)ep->context;code=ep->record->code;if(code==0x80000003UL&&g_guide58_code_live&&g_guide58_active){a=(DWORD)(ULONG_PTR)ep->record->address;if(a!=g_guide58_dispatch&&c->Eip-1UL!=g_guide58_dispatch)return 0;guide58_write_byte(g_guide58_dispatch,(BYTE)g_guide58_orig);g_guide58_code_live=0;c->Eip=g_guide58_dispatch;c->EFlags|=0x100UL;g_guide58_pending=1;if(mh24_safe(c->Esp+4,4))evt=*(DWORD*)(ULONG_PTR)(c->Esp+4);if(mh24_safe(evt,0x20)){msg=*(DWORD*)(ULONG_PTR)(evt+4);subp=*(DWORD*)(ULONG_PTR)(evt+0x10);sender=*(DWORD*)(ULONG_PTR)(evt+0x18);}if(msg==0x0E&&mh24_safe(subp,0x20))subcode=*(DWORD*)(ULONG_PTR)subp;if(g_guide58_count<GUIDE58_MAX_HITS){GUIDE58_HIT*h=&g_guide58_hit[g_guide58_count++];h->tick=mh12_now();h->caller=mh24_safe(c->Esp,4)?*(DWORD*)(ULONG_PTR)c->Esp:0;h->ecx=c->Ecx;h->evt=evt;h->msg=msg;h->subp=subp;h->subcode=subcode;h->sender=sender;for(i=0;i<8;i++)h->ev[i]=mh24_safe(evt+i*4,4)?*(DWORD*)(ULONG_PTR)(evt+i*4):0;for(i=0;i<8;i++)h->sub[i]=mh24_safe(subp+i*4,4)?*(DWORD*)(ULONG_PTR)(subp+i*4):0;}else g_guide58_overflow++;return -1;}if(code==0x80000004UL&&g_guide58_pending){g_guide58_pending=0;c->EFlags&=~0x100UL;if(g_guide58_active&&guide58_write_byte(g_guide58_dispatch,0xCC))g_guide58_code_live=1;return -1;}return 0;}
typedef void* (STDCALL *GUIDE58_ADD_VEH)(DWORD,MH41_VEH);
static void install_guide58_exception(void){HMODULE k;GUIDE58_ADD_VEH add;void*h;if(g_guide58_installed)return;g_guide58_installed=1;if(!pGetProcAddress&&!init_kernel())return;k=find_module("kernel32.dll");add=k?(GUIDE58_ADD_VEH)pGetProcAddress(k,"AddVectoredExceptionHandler"):0;if(!add)return;h=add(1,guide58_exception);if(h)append_line("GUIDE58 XUI dispatcher VEH installed");else append_line("GUIDE58 VEH install failed");}
static void guide58_hotkey_poll(void){if(SR_COMPACT_TRACE)return;DWORD down=0,now;if(!pGetAsyncKeyState)return;down=(pGetAsyncKeyState(0x78)&0x8000)?1:0;if(down&&!g_guide58_f9_down)guide58_arm();g_guide58_f9_down=down;if(g_guide58_active){now=mh12_now();if((DWORD)(now-g_guide58_arm_tick)>=4000UL){append_line("GUIDE58 WINDOW_END");guide58_dump();}}}
typedef void* (STDCALL *MH41_ADD_VEH)(DWORD,MH41_VEH);
typedef struct {DWORD tick,which,fault,eip,cur;} MH41_HIT;
static MH41_HIT g_mh41_hit[MH41_MAX];
static volatile DWORD g_mh41_count,g_mh41_armed,g_mh41_temp,g_mh41_installed,g_mh41_done,g_mh41_pending,g_mh41_clamps;
static DWORD g_mh41_page,g_mh41_oldprot,g_mh41_target1,g_mh41_target2;
static LONG STDCALL mh41_exception(MH41_EXCEPTION_POINTERS *ep){
    MH41_CONTEXT32*c;DWORD code,i0=0,i1=0,tmp=0,which=0xFFFFFFFFUL;
    if(!ep||!ep->record)return 0;c=(MH41_CONTEXT32*)ep->context;if(!c)return 0;code=ep->record->code;
    if(ep->record->count>0)i0=(DWORD)ep->record->info[0];if(ep->record->count>1)i1=(DWORD)ep->record->info[1];
    if(code==0xC0000005UL&&g_mh41_armed&&i0==1UL&&i1>=g_mh41_page&&i1<g_mh41_page+0x1000UL){
        if(i1==g_mh41_target1)which=1;else if(i1==g_mh41_target2)which=2;
        g_mh41_pending=(which!=0xFFFFFFFFUL)?i1:0;
        if(which!=0xFFFFFFFFUL&&g_mh41_count<MH41_MAX){
            MH41_HIT*h=&g_mh41_hit[g_mh41_count++];h->tick=mh12_now();h->which=which;h->fault=i1;h->eip=c->Eip;h->cur=mh24_safe(i1,4)?*(DWORD*)(ULONG_PTR)i1:0;
        }
        if(pVirtualProtect((void*)(ULONG_PTR)g_mh41_page,0x1000,0x04,&tmp)){g_mh41_temp=1;c->EFlags|=0x100UL;return -1;}
        return 0;
    }
    if(code==0x80000004UL&&g_mh41_temp){
        g_mh41_temp=0;c->EFlags&=~0x100UL;
        if(g_mh41_pending&&mh24_safe(g_mh41_pending,4)){*(DWORD*)(ULONG_PTR)g_mh41_pending=0x3F800000UL;g_mh41_clamps++;}
        g_mh41_pending=0;
        if(g_mh41_done){pVirtualProtect((void*)(ULONG_PTR)g_mh41_page,0x1000,g_mh41_oldprot,&tmp);g_mh41_armed=0;}
        else pVirtualProtect((void*)(ULONG_PTR)g_mh41_page,0x1000,0x02,&tmp);
        return -1;
    }
    return 0;
}
static void install_mh41_exception(void){ /* TITLE54: Candidate42 VEH permanently disabled in stable baseline */
}
static void mh41_arm(DWORD now){ (void)now; /* TITLE54: never page-protect XUI alpha objects */
}
static void mh41_disarm(void){DWORD tmp;if(g_mh41_armed&&!g_mh41_temp){pVirtualProtect((void*)(ULONG_PTR)g_mh41_page,0x1000,g_mh41_oldprot,&tmp);g_mh41_armed=0;}}
static void mh41_dump(void){
    DWORD i,v1=0,v2=0;char a[16],b[16],c[16],d[16];mh41_disarm();if(mh24_safe(g_mh41_target1,4))v1=*(DWORD*)(ULONG_PTR)g_mh41_target1;if(mh24_safe(g_mh41_target2,4))v2=*(DWORD*)(ULONG_PTR)g_mh41_target2;u32dec(a,g_mh41_clamps);u32hex(b,g_mh41_target1);u32hex(c,v1);u32hex(d,v2);append_text("MENU43 ALPHA_DUMP clamps=");append_text(a);append_text(" pc_alpha_addr=");append_text(b);append_text(" pc_alpha=");append_text(c);append_text(" pano_alpha=");append_line(d);
    for(i=0;i<g_mh41_count;i++){MH41_HIT*h=&g_mh41_hit[i];u32dec(a,i);u32dec(b,(h->tick>=g_mh12_epoch)?h->tick-g_mh12_epoch:0);u32dec(c,h->which);u32hex(d,h->eip);append_text("MENU43 ALPHA_FIRST_WRITE idx=");append_text(a);append_text(" t_ms=");append_text(b);append_text(" which=");append_text(c);append_text(" eip=");append_text(d);u32hex(a,h->cur);append_text(" retail_old=");append_line(a);}
    append_line("MENU43 ALPHA_DUMP_END");
}


/* ----- MENUTITLE48: hidden title input-sender state trace -----
   Trace 45/46 showed the accepted 0x0E/subcode3 notification and the early
   generic control path both identify sender handle 0x0001000F. Trace 47 then
   proved 0x798EEA is only a generic virtual-dispatch helper. Trace 48 resolves
   handle 0x1000F through the proven retail XUI resolver, identifies its class,
   and snapshots the title controller plus sender/stage objects around the
   authored frame-300 (~5s) transition. Candidate42's early prompt clamp stays
   active. Passive reads/calls only; no title/input state is modified. */
#define MH48_SNAP_MAX 16
#define MH48_OWNER_WORDS 32
#define MH48_OBJ_WORDS 96
#define MH48_HANDLE 0x0001000FUL
typedef DWORD (STDCALL *MH48_CLASS_FN)(DWORD);
typedef DWORD (STDCALL *MH48_STR_FN)(const unsigned short*);
typedef DWORD (STDCALL *MH48_CMP_FN)(DWORD,DWORD);
typedef struct {DWORD tick;DWORD owner[MH48_OWNER_WORDS];DWORD obj[MH48_OBJ_WORDS];DWORD stage[MH48_OBJ_WORDS];} MH48_SNAP;
static MH48_SNAP g_mh48_snap[MH48_SNAP_MAX];
static volatile DWORD g_mh45_installed,g_mh45_init,g_mh45_count;
static DWORD g_mh48_owner,g_mh48_root,g_mh48_h1,g_mh48_obj,g_mh48_stageptr,g_mh48_class;
static DWORD g_mh48_classmatch[5];
static const DWORD g_mh48_when[MH48_SNAP_MAX-1]={0,250,500,1000,3000,4500,4850,5000,5150,5350,5600,5900,6200,6600,7000};
static void mh48_read_words(DWORD p,DWORD*n,DWORD count){DWORD i;if(!n)return;for(i=0;i<count;i++)n[i]=mh24_safe(p+i*4,4)?*(DWORD*)(ULONG_PTR)(p+i*4):0;}
static void mh45_init_once(void){
    DWORD base=ct_title_base(),o=0,root=0,out=0;MH40_STAGE_FN stage;MH40_INTERNAL_FN intern;MH48_CLASS_FN cls;MH48_STR_FN istr;MH48_CMP_FN cmp;DWORD c=0,i;
    static const DWORD srva[5]={0x00B0D464UL,0x00B0D44CUL,0x00B0CEE8UL,0x00B0CF00UL,0x00B0D438UL};
    if(g_mh45_init||!base||!g_mh12_active)return;
    if(mh24_safe(base+MH24_TITLE_GLOBAL_RVA,4))o=*(DWORD*)(ULONG_PTR)(base+MH24_TITLE_GLOBAL_RVA);
    if(mh24_safe(base+MH40_ROOT_GLOBAL_RVA,4))root=*(DWORD*)(ULONG_PTR)(base+MH40_ROOT_GLOBAL_RVA);
    if(!mh24_safe(o,0x80)||!root)return;
    g_mh48_owner=o;g_mh48_root=root;
    stage=(MH40_STAGE_FN)(ULONG_PTR)(base+0x00782E9BUL);intern=(MH40_INTERNAL_FN)(ULONG_PTR)(base+0x00780311UL);
    if(stage(MH48_HANDLE,&out)==0)g_mh48_h1=out;
    g_mh48_obj=intern(MH48_HANDLE,root);
    if(out)g_mh48_stageptr=intern(out,root);
    cls=(MH48_CLASS_FN)(ULONG_PTR)(base+0x007755D5UL);istr=(MH48_STR_FN)(ULONG_PTR)(base+0x0077ACFFUL);cmp=(MH48_CMP_FN)(ULONG_PTR)(base+0x00777CA5UL);
    if(cls)c=cls(MH48_HANDLE);g_mh48_class=c;
    if(c&&istr&&cmp){for(i=0;i<5;i++){DWORD q=istr((const unsigned short*)(ULONG_PTR)(base+srva[i]));g_mh48_classmatch[i]=q?cmp(c,q):0;}}
    g_mh45_init=1;
}
static void mh48_capture(DWORD rel){MH48_SNAP*s;if(g_mh45_count>=MH48_SNAP_MAX)return;s=&g_mh48_snap[g_mh45_count++];s->tick=rel;mh48_read_words(g_mh48_owner,s->owner,MH48_OWNER_WORDS);mh48_read_words(g_mh48_obj,s->obj,MH48_OBJ_WORDS);mh48_read_words(g_mh48_stageptr,s->stage,MH48_OBJ_WORDS);}
static void mh45_poll(DWORD rel){DWORD idx;if(!g_mh45_init)mh45_init_once();if(!g_mh45_init)return;idx=g_mh45_count;if(idx>=MH48_SNAP_MAX-1)return;if(rel>=g_mh48_when[idx])mh48_capture(rel);}
static void install_mh45_exception(void){if(g_mh45_installed)return;g_mh45_installed=1;append_line("MENU48 hidden-sender state trace ready");}
static void mh45_dump(void){
    DWORD i,j;char a[16],b[16],c[16],d[16];if(!g_mh45_init)mh45_init_once();if(g_mh45_init&&g_mh45_count<MH48_SNAP_MAX)mh48_capture((DWORD)(mh12_now()-g_mh12_epoch));
    u32dec(a,g_mh45_count);u32hex(b,g_mh48_owner);u32hex(c,g_mh48_obj);u32hex(d,g_mh48_stageptr);append_text("MENU48 DUMP count=");append_text(a);append_text(" owner=");append_text(b);append_text(" sender=0x0001000F obj=");append_text(c);append_text(" stageptr=");append_line(d);
    u32hex(a,g_mh48_h1);u32hex(b,g_mh48_class);append_text("MENU48 RESOLVE h1=");append_text(a);append_text(" class=");append_line(b);
    append_text("MENU48 CLASS_MATCH XuiButton=");u32dec(a,g_mh48_classmatch[0]);append_text(a);append_text(" XuiCheckbox=");u32dec(a,g_mh48_classmatch[1]);append_text(a);append_text(" XuiListItem=");u32dec(a,g_mh48_classmatch[2]);append_text(a);append_text(" XuiScrollEnd=");u32dec(a,g_mh48_classmatch[3]);append_text(a);append_text(" XuiSlider=");u32dec(a,g_mh48_classmatch[4]);append_line(a);
    for(i=0;i<g_mh45_count;i++){u32dec(a,i);u32dec(b,g_mh48_snap[i].tick);append_text("MENU48 SNAP idx=");append_text(a);append_text(" t_ms=");append_line(b);if(i==0){for(j=0;j<MH48_OWNER_WORDS;j++){u32hex(a,j*4);u32hex(b,g_mh48_snap[i].owner[j]);append_text("MENU48 BASE region=owner off=");append_text(a);append_text(" v=");append_line(b);}for(j=0;j<MH48_OBJ_WORDS;j++){if(j==5)continue;u32hex(a,j*4);u32hex(b,g_mh48_snap[i].obj[j]);append_text("MENU48 BASE region=sender off=");append_text(a);append_text(" v=");append_line(b);}for(j=0;j<MH48_OBJ_WORDS;j++){if(j==5)continue;u32hex(a,j*4);u32hex(b,g_mh48_snap[i].stage[j]);append_text("MENU48 BASE region=stage off=");append_text(a);append_text(" v=");append_line(b);}}
        else {MH48_SNAP*pr=&g_mh48_snap[i-1];for(j=0;j<MH48_OWNER_WORDS;j++){if(pr->owner[j]!=g_mh48_snap[i].owner[j]){u32hex(a,j*4);u32hex(b,pr->owner[j]);u32hex(c,g_mh48_snap[i].owner[j]);append_text("MENU48 CHANGE region=owner off=");append_text(a);append_text(" old=");append_text(b);append_text(" new=");append_line(c);}}for(j=0;j<MH48_OBJ_WORDS;j++){if(j==5)continue;if(pr->obj[j]!=g_mh48_snap[i].obj[j]){u32hex(a,j*4);u32hex(b,pr->obj[j]);u32hex(c,g_mh48_snap[i].obj[j]);append_text("MENU48 CHANGE region=sender off=");append_text(a);append_text(" old=");append_text(b);append_text(" new=");append_line(c);}}for(j=0;j<MH48_OBJ_WORDS;j++){if(j==5)continue;if(pr->stage[j]!=g_mh48_snap[i].stage[j]){u32hex(a,j*4);u32hex(b,pr->stage[j]);u32hex(c,g_mh48_snap[i].stage[j]);append_text("MENU48 CHANGE region=stage off=");append_text(a);append_text(" old=");append_text(b);append_text(" new=");append_line(c);}}}
    }
    {DWORD base=ct_title_base();if(base){ct_dump_code_n("MENU48_TITLE_VTABLE_REGION",base+0x00027820UL,0x00001880UL);}}
    append_line("MENU48 DUMP_END");
}

static void mh25_poll(void){ /* TITLE54: all experimental title samplers/clamps hard-disabled */ }
static void mh25_capture_final(void){ /* TITLE54: no-op */ }
static void mh25_dump(void){ /* TITLE54: no-op */ }

/* ----- MENUHANG15: targeted base.pws overlapped-read timeline -----
   Trace 14 isolated post-movie file activity to game.data (finished by ~47ms)
   and base.pws (six 160 KiB ReadFile requests spanning ~6.1s).  base.pws showed
   done_bytes=0, strongly suggesting overlapped/asynchronous ReadFile use.
   This probe remains silent before F10.  It records each base.pws request in
   memory, including offset/event/caller/return/error and snapshots OVERLAPPED
   completion fields only after Press Start when F10 is pressed. */
#define MH14_MAX_FILES 256
#define MH14_PATH_CHARS 160
#define MH15_MAX_READS 32
typedef struct {
    HANDLE h;
    DWORD used,closed;
    DWORD open_tick,open_rva,access,share,disp,flags;
    DWORD first_read_tick,last_read_tick,close_tick;
    DWORD read_calls,readex_calls,map_calls;
    DWORD bytes_req,bytes_done,read_ms,max_read_ms;
    char path[MH14_PATH_CHARS];
} MH14_FILE;
typedef struct {
    DWORD used,tick,dur_ms,caller_rva,bytes,ret,err,tid;
    HANDLE h;
    void *ov;
    DWORD off_lo,off_hi,event,int_submit,bytes_submit;
} MH15_READ;
static MH14_FILE g_mh14_files[MH14_MAX_FILES];
static MH15_READ g_mh15_reads[MH15_MAX_READS];
static DWORD g_mh14_dumped,g_mh14_overflow,g_mh15_read_count,g_mh15_read_overflow;
static DWORD mh14_orig_createa,mh14_orig_createw,mh14_orig_read,mh14_orig_readex,mh14_orig_close,mh14_orig_mapa,mh14_orig_mapw;

/* MENUHANG16: only buffer synchronization calls that involve one of the
   OVERLAPPED event handles submitted by base.pws ReadFile. */
#define MH16_MAX_SYNCS 64
typedef struct { DWORD used,tick,dur_ms,kind,caller_rva,tid,timeout,result,read_idx; HANDLE h; } MH16_SYNC;
static MH16_SYNC g_mh16_syncs[MH16_MAX_SYNCS];
static DWORD g_mh16_sync_count,g_mh16_sync_overflow;
static DWORD mh16_orig_wait1,mh16_orig_waitm,mh16_orig_getov;

/* MENUFAST19: bounded repeated causality test. Candidate 18 proved that a
   single pulse at a new base.pws read count can advance many worker states,
   but the worker can return to the same wait more than once without issuing a
   new file read.  Pulse the same real event on up to 8 target-wait visits for
   a given read count, with a 64-pulse global ceiling, and stop immediately on
   the user's F10 marker.  This is intentionally bounded: if eight wakeups do
   not advance a state, the retail wait is allowed to block normally. */
#define MH19_MAX_PULSES 64
#define MH19_MAX_WAITS 96
#define MH19_PER_COUNT_LIMIT 8
typedef struct { DWORD tick,read_count,visit_for_count,caller_rva,set_ok; HANDLE h; } MH19_PULSE;
typedef struct { DWORD tick,dur_ms,read_count,visit_for_count,did_pulse,result; HANDLE h; } MH19_WAIT;
static MH19_PULSE g_mh19_pulse[MH19_MAX_PULSES];
static MH19_WAIT g_mh19_wait[MH19_MAX_WAITS];
static DWORD g_mh19_pulse_count,g_mh19_wait_count,g_mh19_wait_overflow;
static DWORD g_mh19_count_key=0xFFFFFFFFUL,g_mh19_visits_for_count;
static int mh16_event_match(HANDLE h,DWORD *idx){DWORD i;for(i=0;i<g_mh15_read_count;i++)if(g_mh15_reads[i].event==(DWORD)(ULONG_PTR)h){if(idx)*idx=i;return 1;}return 0;}
static void mh16_sync_note(DWORD kind,HANDLE h,DWORD st,DWORD en,DWORD timeout,DWORD result,DWORD caller,DWORD idx){MH16_SYNC*x;if(!g_mh12_active||g_mh16_sync_count>=MH16_MAX_SYNCS){if(g_mh12_active)g_mh16_sync_overflow++;return;}x=&g_mh16_syncs[g_mh16_sync_count++];mem_zero(x,sizeof(*x));x->used=1;x->tick=st;x->dur_ms=en-st;x->kind=kind;x->caller_rva=caller;x->tid=pGetCurrentThreadId?pGetCurrentThreadId():0;x->timeout=timeout;x->result=result;x->read_idx=idx;x->h=h;}
static DWORD STDCALL mh16_WaitForSingleObject(HANDLE h,DWORD ms){DWORD st=mh12_now(),r,idx=0,caller=mh14_caller_rva(__builtin_return_address(0));r=((DWORD (STDCALL*)(HANDLE,DWORD))(ULONG_PTR)mh16_orig_wait1)(h,ms);if(mh16_event_match(h,&idx))mh16_sync_note(1,h,st,mh12_now(),ms,r,caller,idx);return r;}
static DWORD STDCALL mh16_WaitForMultipleObjects(DWORD n,const HANDLE*hs,BOOL all,DWORD ms){DWORD st=mh12_now(),en,r,i,idx=0,caller=mh14_caller_rva(__builtin_return_address(0)),visit=0,did=0;
    int target=g_mh12_active && !g_mh19_stop && caller==0x005DAD63UL && n==3 && hs && !all && ms==0xFFFFFFFFUL && g_mh15_read_count>=4 && g_mh15_read_count<=32;
    if(target){
        if(g_mh19_count_key!=g_mh15_read_count){g_mh19_count_key=g_mh15_read_count;g_mh19_visits_for_count=0;}
        visit=++g_mh19_visits_for_count;
        if(visit<=MH19_PER_COUNT_LIMIT && g_mh19_pulse_count<MH19_MAX_PULSES && pSetEvent){
            MH19_PULSE *q=&g_mh19_pulse[g_mh19_pulse_count++];
            q->tick=st;q->read_count=g_mh15_read_count;q->visit_for_count=visit;q->caller_rva=caller;q->h=hs[2];
            q->set_ok=(DWORD)pSetEvent(hs[2]);did=1;
        }
    }
    r=((DWORD (STDCALL*)(DWORD,const HANDLE*,BOOL,DWORD))(ULONG_PTR)mh16_orig_waitm)(n,hs,all,ms);en=mh12_now();
    if(target){
        if(g_mh19_wait_count<MH19_MAX_WAITS){MH19_WAIT*q=&g_mh19_wait[g_mh19_wait_count++];q->tick=st;q->dur_ms=en-st;q->read_count=g_mh15_read_count;q->visit_for_count=visit;q->did_pulse=did;q->result=r;q->h=hs[2];}
        else g_mh19_wait_overflow++;
    }
    if(hs)for(i=0;i<n;i++)if(mh16_event_match(hs[i],&idx)){mh16_sync_note(2,hs[i],st,en,ms,r,caller,idx);break;}return r;}
static BOOL STDCALL mh16_GetOverlappedResult(HANDLE h,void*ov,DWORD*bytes,BOOL wait){DWORD st=mh12_now(),idx=0,i,caller=mh14_caller_rva(__builtin_return_address(0));BOOL r=((PFN_GetOverlappedResult)(ULONG_PTR)mh16_orig_getov)(h,ov,bytes,wait);for(i=0;i<g_mh15_read_count;i++)if(g_mh15_reads[i].ov==ov){idx=i;mh16_sync_note(3,(HANDLE)(ULONG_PTR)g_mh15_reads[i].event,st,mh12_now(),wait?0xFFFFFFFFUL:0,(DWORD)r,caller,idx);break;}return r;}

static void mh14_copy_a(char *d,const char *s){DWORD i=0;if(!d)return;if(s)while(s[i]&&i+1<MH14_PATH_CHARS){d[i]=s[i];i++;}d[i]=0;}
static void mh14_copy_w(char *d,const unsigned short *s){DWORD i=0;if(!d)return;if(s)while(s[i]&&i+1<MH14_PATH_CHARS){unsigned short c=s[i];d[i]=(c<128)?(char)c:'?';i++;}d[i]=0;}
static int mh15_base_pws(const char *s){const char *q="base.pws";DWORD i,j;if(!s)return 0;for(i=0;s[i];i++){for(j=0;q[j];j++){char a=s[i+j],b=q[j];if(!a)return 0;if(a>='A'&&a<='Z')a+=32;if(a!=b)break;}if(!q[j])return 1;}return 0;}
static MH14_FILE *mh14_find(HANDLE h){DWORD i;for(i=0;i<MH14_MAX_FILES;i++)if(g_mh14_files[i].used&&g_mh14_files[i].h==h&&!g_mh14_files[i].closed)return &g_mh14_files[i];return 0;}
static MH14_FILE *mh14_alloc(HANDLE h){DWORD i;for(i=0;i<MH14_MAX_FILES;i++)if(!g_mh14_files[i].used){mem_zero(&g_mh14_files[i],sizeof(g_mh14_files[i]));g_mh14_files[i].used=1;g_mh14_files[i].h=h;return &g_mh14_files[i];}g_mh14_overflow++;return 0;}
static DWORD mh14_caller_rva(void *ret){DWORD a=(DWORD)(ULONG_PTR)ret,b=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");return (b&&a>=b)?a-b:0;}
static void mh14_note_open(HANDLE h,const char *a,const unsigned short *w,DWORD rva,DWORD access,DWORD share,DWORD disp,DWORD flags){MH14_FILE *f;if((LONG)(ULONG_PTR)h==-1||!h)return;f=mh14_alloc(h);if(!f)return;f->open_tick=mh12_now();f->open_rva=rva;f->access=access;f->share=share;f->disp=disp;f->flags=flags;if(a)mh14_copy_a(f->path,a);else mh14_copy_w(f->path,w);}
static HANDLE STDCALL mh14_CreateFileA(const char *name,DWORD access,DWORD share,void *sa,DWORD disp,DWORD flags,HANDLE tmpl){HANDLE h=((PFN_CreateFileA)(ULONG_PTR)mh14_orig_createa)(name,access,share,sa,disp,flags,tmpl);mh14_note_open(h,name,0,mh14_caller_rva(__builtin_return_address(0)),access,share,disp,flags);return h;}
static HANDLE STDCALL mh14_CreateFileW(const unsigned short *name,DWORD access,DWORD share,void *sa,DWORD disp,DWORD flags,HANDLE tmpl){HANDLE h=((PFN_CreateFileW)(ULONG_PTR)mh14_orig_createw)(name,access,share,sa,disp,flags,tmpl);mh14_note_open(h,0,name,mh14_caller_rva(__builtin_return_address(0)),access,share,disp,flags);return h;}
static void mh15_record_read(MH14_FILE *f,HANDLE h,DWORD st,DWORD en,DWORD bytes,void *ov,BOOL r,DWORD err,DWORD caller){MH15_READ *x;XOVERLAPPED_LITE *o=(XOVERLAPPED_LITE*)ov;if(!f||!mh15_base_pws(f->path)||!mh12_in_window(en))return;if(g_mh15_read_count>=MH15_MAX_READS){g_mh15_read_overflow++;return;}x=&g_mh15_reads[g_mh15_read_count++];mem_zero(x,sizeof(*x));x->used=1;x->tick=st;x->dur_ms=en-st;x->caller_rva=caller;x->bytes=bytes;x->ret=(DWORD)r;x->err=err;x->tid=pGetCurrentThreadId?pGetCurrentThreadId():0;x->h=h;x->ov=ov;if(o){x->off_lo=o->Offset;x->off_hi=o->OffsetHigh;x->event=o->hEvent;x->int_submit=o->InternalLow;x->bytes_submit=o->InternalHigh;}}
static BOOL STDCALL mh14_ReadFile(HANDLE h,void *buf,DWORD bytes,DWORD *got,void *ov){DWORD st=mh12_now(),en,err=0,caller=mh14_caller_rva(__builtin_return_address(0));BOOL r=((PFN_ReadFile)(ULONG_PTR)mh14_orig_read)(h,buf,bytes,got,ov);if(pGetLastError)err=pGetLastError();en=mh12_now();if(mh12_in_window(en)){MH14_FILE *f=mh14_find(h);if(f){DWORD n=(r&&got)?*got:0;if(!f->read_calls)f->first_read_tick=st;f->last_read_tick=en;f->read_calls++;f->bytes_req+=bytes;f->bytes_done+=n;f->read_ms+=en-st;if(en-st>f->max_read_ms)f->max_read_ms=en-st;mh15_record_read(f,h,st,en,bytes,ov,r,err,caller);}}if(pSetLastError)pSetLastError(err);return r;}
static BOOL STDCALL mh14_ReadFileEx(HANDLE h,void *buf,DWORD bytes,void *ov,void *cb){DWORD st=mh12_now();BOOL r=((PFN_ReadFileEx)(ULONG_PTR)mh14_orig_readex)(h,buf,bytes,ov,cb);if(mh12_in_window(st)){MH14_FILE *f=mh14_find(h);if(f){if(!f->read_calls&&!f->readex_calls)f->first_read_tick=st;f->last_read_tick=st;f->readex_calls++;f->bytes_req+=bytes;}}return r;}
static HANDLE STDCALL mh14_CreateFileMappingA(HANDLE h,void *sa,DWORD prot,DWORD hi,DWORD lo,const char *name){HANDLE r=((PFN_CreateFileMappingA)(ULONG_PTR)mh14_orig_mapa)(h,sa,prot,hi,lo,name);if(mh12_in_window(mh12_now())){MH14_FILE *f=mh14_find(h);if(f)f->map_calls++;}return r;}
static HANDLE STDCALL mh14_CreateFileMappingW(HANDLE h,void *sa,DWORD prot,DWORD hi,DWORD lo,const unsigned short *name){HANDLE r=((PFN_CreateFileMappingW)(ULONG_PTR)mh14_orig_mapw)(h,sa,prot,hi,lo,name);if(mh12_in_window(mh12_now())){MH14_FILE *f=mh14_find(h);if(f)f->map_calls++;}return r;}
static BOOL STDCALL mh14_CloseHandle(HANDLE h){DWORD now=mh12_now();MH14_FILE *f=mh14_find(h);if(f){if(g_mh12_active){f->closed=1;f->close_tick=now;}else{mem_zero(f,sizeof(*f));}}return ((PFN_CloseHandle)(ULONG_PTR)mh14_orig_close)(h);}
static int mh15_safe_ov(void *p){MEMORY_BASIC_INFORMATION_LITE m;DWORD a=(DWORD)(ULONG_PTR)p,b;if(!p||!pVirtualQuery)return 0;if(!pVirtualQuery(p,&m,sizeof(m)))return 0;if(m.State!=0x1000UL||(m.Protect&0x101UL))return 0;b=(DWORD)(ULONG_PTR)m.BaseAddress+m.RegionSize;return a+sizeof(XOVERLAPPED_LITE)<=b;}
static void mh14_dump(void){DWORD i,now=mh12_now();char a[16],b[16],c[16],d[16],e[16],fbuf[16],g[16],hh[16],ii[16],jj[16],kk[16],ll[16],mm[16],nn[16],oo[16];if(g_mh14_dumped)return;g_mh14_dumped=1;u32dec(a,now-g_mh12_epoch);u32dec(b,g_mh14_overflow);u32dec(c,g_mh15_read_count);u32dec(d,g_mh15_read_overflow);append_text("MENU15 DUMP_BEGIN t_ms=");append_text(a);append_text(" file_overflow=");append_text(b);append_text(" reads=");append_text(c);append_text(" read_overflow=");append_line(d);for(i=0;i<MH14_MAX_FILES;i++){MH14_FILE *f=&g_mh14_files[i];if(!f->used||!mh15_base_pws(f->path))continue;u32dec(a,(f->open_tick>=g_mh12_epoch)?f->open_tick-g_mh12_epoch:0);u32hex(b,(DWORD)(ULONG_PTR)f->h);u32hex(c,f->open_rva);u32hex(d,f->access);u32hex(e,f->share);u32hex(fbuf,f->disp);u32hex(g,f->flags);append_text("MENU15 BASE_OPEN path=");append_text(f->path);append_text(" t_ms=");append_text(a);append_text(" h=");append_text(b);append_text(" open_rva=");append_text(c);append_text(" access=");append_text(d);append_text(" share=");append_text(e);append_text(" disp=");append_text(fbuf);append_text(" flags=");append_line(g);}
for(i=0;i<g_mh15_read_count;i++){MH15_READ *x=&g_mh15_reads[i];XOVERLAPPED_LITE *o=(XOVERLAPPED_LITE*)x->ov;DWORD il=x->int_submit,ih=x->bytes_submit,ol=x->off_lo,oh=x->off_hi,ev=x->event,valid=mh15_safe_ov(o);if(valid){il=o->InternalLow;ih=o->InternalHigh;ol=o->Offset;oh=o->OffsetHigh;ev=o->hEvent;}u32dec(a,(x->tick>=g_mh12_epoch)?x->tick-g_mh12_epoch:0);u32dec(b,x->dur_ms);u32hex(c,x->caller_rva);u32dec(d,x->bytes);u32dec(e,x->ret);u32dec(fbuf,x->err);u32hex(hh,(DWORD)(ULONG_PTR)x->ov);u32hex(ii,x->off_lo);u32hex(jj,x->off_hi);u32hex(kk,x->event);u32hex(ll,il);u32dec(mm,ih);u32hex(nn,ol);u32hex(oo,oh);u32dec(g,i);append_text("MENU15 BASE_READ idx=");append_text(g);append_text(" t_ms=");append_text(a);append_text(" dur_ms=");append_text(b);append_text(" caller_rva=");append_text(c);append_text(" bytes=");append_text(d);append_text(" ret=");append_text(e);append_text(" err=");append_text(fbuf);u32dec(a,x->tid);append_text(" tid=");append_text(a);append_text(" ov=");append_text(hh);append_text(" off_submit=");append_text(jj);append_text(":");append_text(ii);append_text(" event_submit=");append_text(kk);u32hex(a,x->int_submit);u32dec(b,x->bytes_submit);u32dec(c,valid);append_text(" internal_submit=");append_text(a);append_text(" bytes_submit=");append_text(b);append_text(" ov_valid_now=");append_text(c);append_text(" internal_now=");append_text(ll);append_text(" bytes_now=");append_text(mm);append_text(" off_now=");append_text(oo);append_text(":");append_text(nn);u32hex(a,ev);append_text(" event_now=");append_line(a);}
{
DWORD z;char a2[16],b2[16],c2[16],d2[16],e2[16],f2[16],g2[16],h2[16],i2[16];
u32dec(a2,g_mh16_sync_count);u32dec(b2,g_mh16_sync_overflow);append_text("MENU16 SYNC_DUMP count=");append_text(a2);append_text(" overflow=");append_line(b2);
for(z=0;z<g_mh16_sync_count;z++){MH16_SYNC*x=&g_mh16_syncs[z];u32dec(a2,z);u32dec(b2,(x->tick>=g_mh12_epoch)?x->tick-g_mh12_epoch:0);u32dec(c2,x->dur_ms);u32dec(d2,x->kind);u32hex(e2,x->caller_rva);u32dec(f2,x->tid);u32hex(g2,(DWORD)(ULONG_PTR)x->h);u32dec(h2,x->read_idx);u32hex(i2,x->result);append_text("MENU16 SYNC idx=");append_text(a2);append_text(" t_ms=");append_text(b2);append_text(" dur_ms=");append_text(c2);append_text(" kind=");append_text(d2);append_text(" caller_rva=");append_text(e2);append_text(" tid=");append_text(f2);append_text(" h=");append_text(g2);append_text(" read_idx=");append_text(h2);u32dec(a2,x->timeout);append_text(" timeout=");append_text(a2);append_text(" result=");append_line(i2);}
{DWORD j;char a3[16],b3[16],c3[16],d3[16],e3[16],f3[16];u32dec(a3,g_mh19_pulse_count);append_text("MENU19 FAST_PULSE_DUMP count=");append_line(a3);for(j=0;j<g_mh19_pulse_count&&j<MH19_MAX_PULSES;j++){MH19_PULSE*q=&g_mh19_pulse[j];u32dec(a3,j);u32dec(b3,(q->tick>=g_mh12_epoch)?q->tick-g_mh12_epoch:0);u32dec(c3,q->read_count);u32dec(d3,q->visit_for_count);u32hex(e3,(DWORD)(ULONG_PTR)q->h);u32dec(f3,q->set_ok);append_text("MENU19 FAST_PULSE idx=");append_text(a3);append_text(" t_ms=");append_text(b3);append_text(" read_count=");append_text(c3);append_text(" visit=");append_text(d3);append_text(" event=");append_text(e3);append_text(" set_ok=");append_line(f3);}u32dec(a3,g_mh19_wait_count);u32dec(b3,g_mh19_wait_overflow);append_text("MENU19 WAIT_DUMP count=");append_text(a3);append_text(" overflow=");append_line(b3);for(j=0;j<g_mh19_wait_count&&j<MH19_MAX_WAITS;j++){MH19_WAIT*q=&g_mh19_wait[j];u32dec(a3,j);u32dec(b3,(q->tick>=g_mh12_epoch)?q->tick-g_mh12_epoch:0);u32dec(c3,q->dur_ms);u32dec(d3,q->read_count);u32dec(e3,q->visit_for_count);u32dec(f3,q->did_pulse);append_text("MENU19 WAIT idx=");append_text(a3);append_text(" t_ms=");append_text(b3);append_text(" dur_ms=");append_text(c3);append_text(" read_count=");append_text(d3);append_text(" visit=");append_text(e3);append_text(" pulse=");append_text(f3);u32hex(a3,q->result);append_text(" result=");append_line(a3);}}
/* Dump the retail ReadFile caller only after F10, so code discovery itself does
   not perturb the startup interval. */
{DWORD base=ct_title_base();if(base){DWORD site=base+0x000DD1D5UL;ct_dump_code_n("MENU16_READ_CALLER",site-384,768);ct_dump_code_n("MENU19_EVENT_PRODUCER",base+0x005DC7E8UL-384,768);}}
}
append_line("MENU19 DUMP_END");}



/* ----- MENUTITLE23: incremental Press Start table-range discovery -----
   Trace 22 proved there are no direct absolute references to the three exact
   txt_PressStart* string starts.  The strings sit inside a larger static XUI
   metadata block, so code may reference the containing table/record and index
   within it.  Patch no Shadowrun callsites.  After F10, incrementally scan only
   executable sections for absolute immediates that point anywhere into a small
   window surrounding the retail Press Start metadata at RVA 0x00B0DCxx. */
#define MH23_MAX_REFS 128
#define MH23_CHUNK 0x00008000UL
#define MH23_DATA_LO_RVA 0x00B0D800UL
#define MH23_DATA_HI_RVA 0x00B0E200UL
static DWORD g_mh23_started,g_mh23_done,g_mh23_cursor,g_mh23_end,g_mh23_base;
static DWORD g_mh23_refs[MH23_MAX_REFS],g_mh23_targets[MH23_MAX_REFS],g_mh23_count,g_mh23_overflow;
static int mh23_seen(DWORD a){DWORD i;for(i=0;i<g_mh23_count;i++)if(g_mh23_refs[i]==a)return 1;return 0;}
static int mh23_is_exec_addr(BYTE *exe,DWORD addr){
    BYTE *ntp,*sec;WORD nsec,opt;DWORD i,va,vs,raw,sz,chars,rva;
    if(!exe||addr<(DWORD)(ULONG_PTR)exe)return 0;rva=addr-(DWORD)(ULONG_PTR)exe;
    ntp=exe+((DOS_HDR_LITE*)exe)->e_lfanew;if(*(DWORD*)ntp!=0x4550)return 0;
    nsec=*(WORD*)(ntp+6);opt=*(WORD*)(ntp+20);sec=ntp+24+opt;
    for(i=0;i<nsec;i++,sec+=40){vs=*(DWORD*)(sec+8);va=*(DWORD*)(sec+12);raw=*(DWORD*)(sec+16);chars=*(DWORD*)(sec+36);sz=vs?vs:raw;if(raw>sz)sz=raw;if(rva>=va&&rva<va+sz)return (chars&0x20000000UL)?1:0;}
    return 0;
}
static void mh23_finish(void){
    DWORD i;char a[16],b[16],c[16];
    if(g_mh23_done)return;g_mh23_done=1;u32dec(a,g_mh23_count);u32dec(b,g_mh23_overflow);append_text("MENU23 SCAN_END refs=");append_text(a);append_text(" overflow=");append_line(b);
    for(i=0;i<g_mh23_count;i++){
        DWORD rr=g_mh23_refs[i]-g_mh23_base,tr=g_mh23_targets[i]-g_mh23_base;
        u32dec(a,i);u32hex(b,rr);u32hex(c,tr);append_text("MENU23 REF idx=");append_text(a);append_text(" ref_rva=");append_text(b);append_text(" target_rva=");append_line(c);
        ct_dump_code_n("MENU23_REF_CODE",g_mh23_refs[i]>96?g_mh23_refs[i]-96:g_mh23_refs[i],192);
    }
    /* Dump the static metadata neighborhood once, after the scan completes. */
    ct_dump_code_n("MENU23_PRESSSTART_TABLE",g_mh23_base+0x00B0DA80UL,0x500);
}
static void mh21_poll(void){
    BYTE *exe=(BYTE*)(ULONG_PTR)g_mh23_base;DWORD stop,p,v,lo,hi;
    if(!g_mh23_started||g_mh23_done)return;if(!exe){mh23_finish();return;}
    stop=g_mh23_cursor+MH23_CHUNK;if(stop>g_mh23_end)stop=g_mh23_end;
    lo=g_mh23_base+MH23_DATA_LO_RVA;hi=g_mh23_base+MH23_DATA_HI_RVA;
    for(p=g_mh23_cursor;p+4<=stop;p++){
        if(!mh23_is_exec_addr(exe,p))continue;
        v=*(DWORD*)(ULONG_PTR)p;if(v<lo||v>=hi)continue;
        if(mh23_seen(p))continue;
        if(g_mh23_count<MH23_MAX_REFS){DWORD i=g_mh23_count++;g_mh23_refs[i]=p;g_mh23_targets[i]=v;}else g_mh23_overflow++;
    }
    g_mh23_cursor=stop;if(g_mh23_cursor>=g_mh23_end)mh23_finish();
}
static void mh21_dump(void){
    BYTE *exe,*ntp;DWORD sz;char a[16],b[16],c[16],d[16];
    if(g_mh23_started)return;exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("MENU23 unavailable: Shadowrun.exe not found");return;}
    ntp=exe+((DOS_HDR_LITE*)exe)->e_lfanew;if(*(DWORD*)ntp!=0x4550){append_line("MENU23 unavailable: bad Shadowrun PE");return;}
    sz=*(DWORD*)(ntp+24+56);g_mh23_base=(DWORD)(ULONG_PTR)exe;g_mh23_cursor=g_mh23_base;g_mh23_end=g_mh23_base+sz;g_mh23_started=1;
    u32hex(a,g_mh23_base);u32hex(b,sz);u32hex(c,MH23_DATA_LO_RVA);u32hex(d,MH23_DATA_HI_RVA);
    append_text("MENU23 SCAN_BEGIN exe=");append_text(a);append_text(" size=");append_text(b);append_text(" target_rva=");append_text(c);append_text("..");append_line(d);
    append_line("MENU23 incremental executable-only scan active; leave title screen open until MENU23 SCAN_END appears");
}

/* ----- MENUTITLE20: post-F10 title/UI string + xref discovery -----
   Candidates 17-19 proved that accelerating the background base.pws queue does
   not move the Press Start transition.  Do not perturb startup at all here.
   After the user marks the first visible Press Start frame with F10, scan
   readable process memory for title/front-end strings and, for hits that live
   inside Shadowrun.exe, scan executable sections for direct absolute xrefs.
   All expensive scanning happens after the marker, so it cannot stretch the
   interval we are measuring. */
#define MH20_MAX_HITS 64
#define MH20_MAX_XREFS 96
static DWORD g_mh20_dumped,g_mh20_hits,g_mh20_xrefs,g_mh20_scan_bytes;
static char mh20_lower(char c){return (c>='A'&&c<='Z')?(char)(c+32):c;}
static int mh20_ascii_match(const BYTE *p,DWORD avail,const char *term){
    DWORD i=0;if(!p||!term)return 0;while(term[i]){char a,b;if(i>=avail)return 0;a=(char)p[i];if(!a)return 0;b=term[i];if(mh20_lower(a)!=mh20_lower(b))return 0;i++;}return i?1:0;
}
static int mh20_utf16_match(const BYTE *p,DWORD avail,const char *term){
    DWORD i=0;if(!p||!term)return 0;while(term[i]){char a,b;if(i*2+1>=avail)return 0;if(p[i*2+1]!=0)return 0;a=(char)p[i*2];if(!a)return 0;b=term[i];if(mh20_lower(a)!=mh20_lower(b))return 0;i++;}return i?1:0;
}
static int mh20_readable_protect(DWORD pr){
    DWORD b=pr&0xFFUL;if(pr&0x100UL)return 0; /* PAGE_GUARD */
    if(b==0x01UL||b==0)return 0;             /* NOACCESS */
    return b==0x02UL||b==0x04UL||b==0x08UL||b==0x20UL||b==0x40UL||b==0x80UL;
}
static void mh20_dump_hex_window(const char *tag,DWORD addr,DWORD before,DWORD bytes){
    MEMORY_BASIC_INFORMATION_LITE m;DWORD lo,hi,start,n;if(!pVirtualQuery||!addr)return;
    if(!pVirtualQuery((void*)(ULONG_PTR)addr,&m,sizeof(m))||m.State!=0x1000UL||!mh20_readable_protect(m.Protect))return;
    lo=(DWORD)(ULONG_PTR)m.BaseAddress;hi=lo+m.RegionSize;start=(addr>before)?addr-before:lo;if(start<lo)start=lo;
    n=bytes;if(start+n>hi)n=hi-start;if(n)ct_dump_code_n(tag,start,n);
}
static void mh20_nearest_swf(DWORD hit){
    MEMORY_BASIC_INFORMATION_LITE m;DWORD lo,start,p,found=0;char a[16],b[16],c[16];
    if(!pVirtualQuery||!hit)return;
    if(!pVirtualQuery((void*)(ULONG_PTR)hit,&m,sizeof(m))||m.State!=0x1000UL||!mh20_readable_protect(m.Protect))return;
    lo=(DWORD)(ULONG_PTR)m.BaseAddress;start=(hit-lo>0x00100000UL)?hit-0x00100000UL:lo;
    p=hit;
    while(p>=start+3){
        BYTE *q=(BYTE*)(ULONG_PTR)(p-3);
        if((q[0]=='F'||q[0]=='C'||q[0]=='Z')&&q[1]=='W'&&q[2]=='S'){found=p-3;break;}
        p--; if(p==0)break;
    }
    if(found){
        BYTE *q=(BYTE*)(ULONG_PTR)found;DWORD flen=0;if(found+8<=lo+m.RegionSize)flen=*(DWORD*)(q+4);
        u32hex(a,found);u32dec(b,(DWORD)(hit-found));u32dec(c,flen);
        append_text("MENU20 NEAR_SWF hit=");u32hex(a,hit);append_text(a);append_text(" swf=");u32hex(a,found);append_text(a);
        append_text(" sig=");{char sg[4];sg[0]=(char)q[0];sg[1]='W';sg[2]='S';sg[3]=0;append_text(sg);}
        append_text(" version=");u32dec(a,q[3]);append_text(a);append_text(" distance=");append_text(b);append_text(" declared_len=");append_line(c);
    }
}
static void mh20_xrefs_for(BYTE *exe,DWORD hit,const char *term){
    BYTE *ntp,*sec;WORD nsec,opt;DWORD si,j,vs,va,raw,sz,chars,local=0;char a[16],b[16],c[16];
    if(!exe||g_mh20_xrefs>=MH20_MAX_XREFS)return;ntp=exe+((DOS_HDR_LITE*)exe)->e_lfanew;if(*(DWORD*)ntp!=0x4550)return;
    nsec=*(WORD*)(ntp+6);opt=*(WORD*)(ntp+20);sec=ntp+24+opt;
    for(si=0;si<nsec&&g_mh20_xrefs<MH20_MAX_XREFS;si++,sec+=40){
        vs=*(DWORD*)(sec+8);va=*(DWORD*)(sec+12);raw=*(DWORD*)(sec+16);chars=*(DWORD*)(sec+36);
        if(!(chars&0x20000000UL))continue;sz=vs?vs:raw;if(raw>sz)sz=raw;if(sz<4)continue;
        for(j=0;j+4<=sz&&g_mh20_xrefs<MH20_MAX_XREFS;j++){
            BYTE *q=exe+va+j;if(*(DWORD*)q==hit){
                DWORD qrva=(DWORD)(ULONG_PTR)q-(DWORD)(ULONG_PTR)exe;local++;g_mh20_xrefs++;
                u32hex(a,hit);u32hex(b,qrva);u32hex(c,(j>=2)?*(WORD*)(q-2):0);
                append_text("MENU20 XREF term=");append_text(term);append_text(" target=");append_text(a);
                append_text(" xref_rva=");append_text(b);append_text(" preop=");append_line(c);
                mh20_dump_hex_window("MENU20_XREF_CODE",(DWORD)(ULONG_PTR)q,48,112);
            }
        }
    }
    if(local==0){u32hex(a,hit);append_text("MENU20 XREF_NONE term=");append_text(term);append_text(" target=");append_line(a);}
}
static void mh20_note_hit(BYTE *exe,DWORD exe_base,DWORD exe_end,DWORD addr,DWORD unicode,const char *term,MEMORY_BASIC_INFORMATION_LITE *m){
    char a[16],b[16],c[16],d[16],e[16];if(g_mh20_hits>=MH20_MAX_HITS)return;g_mh20_hits++;
    u32dec(a,g_mh20_hits);u32hex(b,addr);u32dec(c,unicode);u32hex(d,m?m->Protect:0);u32hex(e,m?m->Type:0);
    append_text("MENU20 HIT idx=");append_text(a);append_text(" term=");append_text(term);append_text(" addr=");append_text(b);
    append_text(" unicode=");append_text(c);append_text(" protect=");append_text(d);append_text(" type=");append_text(e);
    if(addr>=exe_base&&addr<exe_end){u32hex(a,addr-exe_base);append_text(" module=Shadowrun.exe rva=");append_line(a);mh20_xrefs_for(exe,addr,term);}
    else append_line(" module=other/heap");
    mh20_dump_hex_window("MENU20_HIT_BYTES",addr,32,96);mh20_nearest_swf(addr);
}
static void mh20_scan_region(BYTE *exe,DWORD exe_base,DWORD exe_end,BYTE *p,DWORD sz,MEMORY_BASIC_INFORMATION_LITE *m){
    static const char *terms[]={"sr_main_banner.swf","sr_main_banner","press start","pressstart","main_banner","mainmenu","main menu"};
    DWORD t,i,nterms=(DWORD)(sizeof(terms)/sizeof(terms[0]));if(!p||sz<4)return;
    for(t=0;t<nterms&&g_mh20_hits<MH20_MAX_HITS;t++){
        const char *term=terms[t];DWORD tl=slen(term);if(!tl)continue;
        for(i=0;i+tl<=sz&&g_mh20_hits<MH20_MAX_HITS;i++){
            BYTE ch=p[i];if(mh20_lower((char)ch)!=mh20_lower(term[0]))continue;
            if(mh20_ascii_match(p+i,sz-i,term))mh20_note_hit(exe,exe_base,exe_end,(DWORD)(ULONG_PTR)(p+i),0,term,m);
            if(i+tl*2<=sz&&mh20_utf16_match(p+i,sz-i,term))mh20_note_hit(exe,exe_base,exe_end,(DWORD)(ULONG_PTR)(p+i),1,term,m);
        }
    }
}
static void mh20_dump(void){
    BYTE *exe;BYTE *ntp;DWORD base,end,sizeimg,addr=0x00010000UL,limit=0x7FFF0000UL;MEMORY_BASIC_INFORMATION_LITE m;char a[16],b[16],c[16];
    if(g_mh20_dumped)return;g_mh20_dumped=1;exe=(BYTE*)find_module("Shadowrun.exe");if(!exe||!pVirtualQuery){append_line("MENU20 unavailable: module/VirtualQuery missing");return;}
    ntp=exe+((DOS_HDR_LITE*)exe)->e_lfanew;if(*(DWORD*)ntp!=0x4550){append_line("MENU20 bad Shadowrun PE");return;}
    base=(DWORD)(ULONG_PTR)exe;sizeimg=*(DWORD*)(ntp+24+56);end=base+sizeimg;
    u32hex(a,base);u32hex(b,sizeimg);append_text("MENU20 SCAN_BEGIN exe=");append_text(a);append_text(" size=");append_line(b);
    while(addr<limit&&g_mh20_scan_bytes<0x30000000UL&&g_mh20_hits<MH20_MAX_HITS){
        DWORD got=pVirtualQuery((void*)(ULONG_PTR)addr,&m,sizeof(m)),rb,rs,next;if(!got)break;rb=(DWORD)(ULONG_PTR)m.BaseAddress;rs=m.RegionSize;
        if(!rs)break;next=rb+rs;if(next<=addr)break;
        if(m.State==0x1000UL&&mh20_readable_protect(m.Protect)){
            /* Avoid huge single regions; the title/UI objects and loaded SWFs
               we care about are small enough to live in ordinary committed
               regions.  Scan up to 64 MiB from each readable region. */
            DWORD use=rs;if(use>0x04000000UL)use=0x04000000UL;
            mh20_scan_region(exe,base,end,(BYTE*)(ULONG_PTR)rb,use,&m);g_mh20_scan_bytes+=use;
        }
        addr=next;
    }
    u32dec(a,g_mh20_hits);u32dec(b,g_mh20_xrefs);u32hex(c,g_mh20_scan_bytes);
    append_text("MENU20 SCAN_END hits=");append_text(a);append_text(" xrefs=");append_text(b);append_text(" scanned_bytes=");append_line(c);
}

static void log_name_u32(const char *name,DWORD v){ char b[16]; u32hex(b,v); append_text(name); append_text(" "); append_line(b); }
static void log_sockaddr(const char *name,const void *vp,INT len){
    if(!vp||len<8){append_line(name);return;}
    const SOCKADDR_IN *a=(const SOCKADDR_IN*)vp; const BYTE *ip=(const BYTE*)&a->sin_addr.s_addr;
    WORD port=(WORD)((a->sin_port>>8)|(a->sin_port<<8)); char pbuf[8]; u16dec(pbuf,port); char oct[4][4];
    for(int k=0;k<4;k++){ unsigned x=ip[k]; char t[4]; int n=0,q=0; do{t[n++]=(char)('0'+x%10);x/=10;}while(x&&n<3); while(n)oct[k][q++]=t[--n]; oct[k][q]=0; }
    append_text(name); append_text(" "); append_text(oct[0]); append_text("."); append_text(oct[1]); append_text("."); append_text(oct[2]); append_text("."); append_text(oct[3]); append_text(":"); append_line(pbuf);
}
static int trace_lan_name(const char *name){
    return streq(name,"XNetCreateKey") || streq(name,"XNetRegisterKey") || streq(name,"XNetUnregisterKey") ||
           streq(name,"XSessionCreate") || streq(name,"XSessionJoinLocal") || streq(name,"XSessionJoinRemote") ||
           streq(name,"XSessionLeaveRemote") || streq(name,"XSessionStart") ||
           streq(name,"XSessionEnd") || streq(name,"XSessionDelete");
}
static void trace_line(const char *name){
    if(g_mh12_active){
        if(streq(name,"XSessionCreate") || streq(name,"XSessionStart") || streq(name,"XSessionModify") ||
           streq(name,"XSessionJoinLocal") || streq(name,"XSessionCreate_PENDING_COMPLETE") ||
           streq(name,"XSessionStart_PENDING_ASYNC") || streq(name,"XSessionStart_ASYNC_COMPLETE")){
            if(streq(name,"XSessionStart"))mh12_property_flush("XSessionStart");
            mh12_event("API",name);
        }
    }
    if(trace_lan_name(name)) append_line(name);
}

/* Regression lineage markers retained for predecessor source tests only.
   CUTTRACE05: resolve Shadowrun's native startup-movie skip gate
   CUTTRACE05 CLOSE
   CUTTRACE05 MOVIE
   CUTTRACE05 NATIVE_STATE name=
   CUTTRACE06: trace the native movie-loop decision helper directly
   CUTTRACE06 GATE name=
*/
/* ----- CUTTRACE10: trace the native movie-loop decision helper directly -----
   This branch deliberately DOES NOT skip anything itself.  CUTSCENE02 proved a
   safe BinkWait tail hook, but it used BinkGoto to force the final frame.  The
   retail title already makes at least one startup movie skippable, so this
   tracer keeps the game's behavior intact and records how that native path
   differs from the unskippable startup movies.

   We tail-hook only BinkWait and BinkClose in Shadowrun.exe's IAT.  Both hooks
   preserve registers, flags, and the exact original stack, run a small
   observer, then JMP to the original Bink export.  There are no return-value
   wrappers and no BinkGoto calls.

   On the first BinkWait for each HBINK we record:
     - frame count (also labels the three known retail startup BIKs),
     - the game's BinkWait caller RVA,
     - a small caller-code window and caller-stack snapshot.
   BinkClose records the frame at which the movie exits and its caller RVA.
   An early close on the movie that is natively skippable gives us the exact
   existing game path to reproduce for the other two movies.
*/
typedef struct { DWORD OriginalFirstThunk,TimeDateStamp,ForwarderChain,Name,FirstThunk; } IMPORT_DESC_LITE;

static DWORD ct_orig_bink_wait_addr;
static DWORD ct_orig_bink_close_addr;
static DWORD ct_orig_bink_open_addr;
static DWORD ct_hooks_installed;
static void *ct_last_bink;
static DWORD ct_seen_binks;
static DWORD ct_last_frame;
static DWORD ct_key_initialized;
static DWORD ct_prev_key_mask;
static DWORD ct_state_valid;
static DWORD ct_state_outer_esi;
static DWORD ct_state_v150;
static DWORD ct_state_v1d4;
static DWORD ct_state_local17;
static DWORD ct_state_b1d8;
static DWORD ct_state_b1d9;
static DWORD ct_state_bcc;
static DWORD ct_state_gskip;

/* CUTTRACE10: the movie loop calls this helper immediately before deciding
   whether to enter the native BinkClose path.  Trace 05 proved that a native
   skip iteration never reaches our BinkWait hook, so this call is the last
   safe observation point before the branch. */
static DWORD ct_gate_orig_target;
static DWORD ct_gate_patch_installed;
static DWORD ct_gate_trace_valid;
static DWORD ct_gate_last_frames;
static DWORD ct_gate_last_ret_al;
static DWORD ct_gate_last_local17;
static DWORD ct_gate_last_v150;
static DWORD ct_gate_last_b1d8;
static DWORD ct_gate_last_b1d9;
static DWORD ct_gate_last_gskip;
static DWORD ct_gate_code_dumped;
static DWORD ct_gate_sample_counter;

static int ascii_ci_eq_char(char a,char b){ if(a>='A'&&a<='Z')a=(char)(a+32); if(b>='A'&&b<='Z')b=(char)(b+32); return a==b; }
static int ascii_contains_ci(const char *s,const char *needle){
    DWORD i,j;if(!s||!needle||!*needle)return 0;
    for(i=0;s[i];i++){for(j=0;needle[j]&&s[i+j]&&ascii_ci_eq_char(s[i+j],needle[j]);j++);if(!needle[j])return 1;}return 0;
}
static int cs_import_name_is(const char *name,const char *want){
    DWORD i=0,j=0;if(!name||!want)return 0;if(name[0]=='_')i=1;
    while(name[i]&&name[i]!='@'&&want[j]&&ascii_ci_eq_char(name[i],want[j])){i++;j++;}
    return want[j]==0 && (name[i]==0 || name[i]=='@');
}
static const char *ct_movie_name(DWORD frames){
    if(frames==0x00000078UL)return "notices_us.bik";
    if(frames==0x000001FEUL)return "logo_pc.bik";
    if(frames==0x00000A3DUL)return "opening_en_us.bik";
    return "unknown.bik";
}
static DWORD ct_title_base(void){ return (DWORD)(ULONG_PTR)find_module("Shadowrun.exe"); }
static DWORD ct_key_mask_now(void){
    DWORD m=0;if(!pGetAsyncKeyState)return 0;
    if(pGetAsyncKeyState(0x1B)&0x8000)m|=1; /* Escape */
    if(pGetAsyncKeyState(0x20)&0x8000)m|=2; /* Space */
    if(pGetAsyncKeyState(0x0D)&0x8000)m|=4; /* Enter */
    return m;
}
static DWORD ct_static_code_dumped;
static void ct_dump_code_n(const char *tag,DWORD addr,DWORD bytes){
    char b[16];BYTE *p=(BYTE*)(ULONG_PTR)addr;DWORD i,off;
    static const char hx[]="0123456789ABCDEF";
    for(off=0;off<bytes;off+=64){
        DWORD n=(bytes-off<64)?(bytes-off):64;
        append_text("CUTTRACE10 ");append_text(tag);append_text(" addr=");u32hex(b,addr+off);append_text(b);append_text(" data=");
        for(i=0;i<n;i++){char q[4];BYTE v=p[off+i];q[0]=hx[v>>4];q[1]=hx[v&15];q[2]=(i==n-1)?0:' ';q[3]=0;append_text(q);}
        append_text("\r\n");
    }
}
static void ct_dump_stack(DWORD *sp){
    char b[16];DWORD i;
    append_text("CUTTRACE10 STACK sp=");u32hex(b,(DWORD)(ULONG_PTR)sp);append_text(b);append_text(" data=");
    for(i=0;i<32;i++){u32hex(b,sp[i]);append_text(b);if(i!=31)append_text(" ");}
    append_text("\r\n");
}
static void ct_dump_regs(DWORD *r){
    char b[16];
    if(!r)return;
    append_text("CUTTRACE10 REGS edi=");u32hex(b,r[0]);append_text(b);append_text(" esi=");u32hex(b,r[1]);append_text(b);
    append_text(" ebp=");u32hex(b,r[2]);append_text(b);append_text(" pushad_esp=");u32hex(b,r[3]);append_text(b);
    append_text(" ebx=");u32hex(b,r[4]);append_text(b);append_text(" edx=");u32hex(b,r[5]);append_text(b);
    append_text(" ecx=");u32hex(b,r[6]);append_text(b);append_text(" eax=");u32hex(b,r[7]);append_line(b);
}
static void ct_dump_close_owner(DWORD *r,void *h){
    DWORD owner,i,*p;char b[16];
    if(!r)return;owner=r[1]; /* Bink-close wrapper keeps its movie-player 'this' in ESI. */
    append_text("CUTTRACE10 OWNER esi=");u32hex(b,owner);append_text(b);append_text(" hbink=");u32hex(b,(DWORD)(ULONG_PTR)h);append_text(b);
    if(owner>=0x00010000UL){
        p=(DWORD*)(ULONG_PTR)owner;
        append_text(" owner24=");u32hex(b,p[9]);append_text(b);append_text(" match24=");append_line(p[9]==(DWORD)(ULONG_PTR)h?"1":"0");
        append_text("CUTTRACE10 OWNER_DWORDS data=");
        for(i=0;i<48;i++){u32hex(b,p[i]);append_text(b);if(i!=47)append_text(" ");}
        append_text("\r\n");
    }else append_line(" owner-invalid");
}
static void ct_trace_native_state(DWORD frames,DWORD *entry_sp){
    DWORD outer=0,v150=0,v1d4=0,local17=0,b1d8=0,b1d9=0,bcc=0,gskip=0,base=ct_title_base();char b[16];
    if(!entry_sp)return;
    /* BinkWait wrapper stack: [0]=BinkWait return, [1]=HBINK, [2]=saved outer ESI,
       [3]=return to movie loop.  The movie loop's current ESP is 16 bytes above
       this hook entry, so its byte local [ESP+17h] is hook_entry+27h. */
    outer=entry_sp[2];
    local17=*((BYTE*)entry_sp+0x27);
    if(outer>=0x00010000UL){
        BYTE *p=(BYTE*)(ULONG_PTR)outer;
        v150=*(DWORD*)(p+0x150);v1d4=*(DWORD*)(p+0x1D4);b1d8=p[0x1D8];b1d9=p[0x1D9];bcc=p[0xCC];
    }
    if(base)gskip=*((BYTE*)(ULONG_PTR)(base+0x00D011F8UL));
    if(!ct_state_valid || outer!=ct_state_outer_esi || v150!=ct_state_v150 || local17!=ct_state_local17 ||
       b1d8!=ct_state_b1d8 || b1d9!=ct_state_b1d9 || bcc!=ct_state_bcc || gskip!=ct_state_gskip){
        append_text("CUTTRACE10 NATIVE_STATE name=");append_text(ct_movie_name(frames));
        append_text(" outer_esi=");u32hex(b,outer);append_text(b);
        append_text(" local17=");u32hex(b,local17);append_text(b);
        append_text(" v150=");u32hex(b,v150);append_text(b);
        append_text(" v1d4=");u32hex(b,v1d4);append_text(b);
        append_text(" b1d8=");u32hex(b,b1d8);append_text(b);
        append_text(" b1d9=");u32hex(b,b1d9);append_text(b);
        append_text(" bcc=");u32hex(b,bcc);append_text(b);
        append_text(" gskip=");u32hex(b,gskip);append_line(b);
        ct_state_valid=1;ct_state_outer_esi=outer;ct_state_v150=v150;ct_state_v1d4=v1d4;ct_state_local17=local17;
        ct_state_b1d8=b1d8;ct_state_b1d9=b1d9;ct_state_bcc=bcc;ct_state_gskip=gskip;
    }
}
static void ct_wait_observe(void *h,DWORD ret,DWORD *entry_sp,DWORD *regs){
    DWORD frames,w,ht,frame,base,mask,up=0;char b[16];
    if(!h)return;w=((DWORD*)h)[0];ht=((DWORD*)h)[1];frames=((DWORD*)h)[2];frame=((DWORD*)h)[3];base=ct_title_base();
    if(h!=ct_last_bink)ct_state_valid=0;
    ct_trace_native_state(frames,entry_sp);
    if(entry_sp)up=entry_sp[3];
    if(h!=ct_last_bink){
        ct_last_bink=h;ct_last_frame=frame;if(ct_seen_binks<16)ct_seen_binks++;
        append_text("CUTTRACE10 MOVIE name=");append_text(ct_movie_name(frames));append_text(" h=");u32hex(b,(DWORD)(ULONG_PTR)h);append_text(b);
        append_text(" w=");u32hex(b,w);append_text(b);append_text(" hgt=");u32hex(b,ht);append_text(b);
        append_text(" frames=");u32hex(b,frames);append_text(b);append_text(" frame=");u32hex(b,frame);append_text(b);
        append_text(" binkwait_ret=");u32hex(b,ret);append_text(b);append_text(" rva=");u32hex(b,(base&&ret>=base)?ret-base:0);append_text(b);
        append_text(" upstream=");u32hex(b,up);append_text(b);append_text(" upstream_rva=");u32hex(b,(base&&up>=base)?up-base:0);append_line(b);
        if(ret>=32)ct_dump_code_n("BINKWAIT_WRAPPER",ret-32,128);ct_dump_stack(entry_sp);ct_dump_regs(regs);
        if(!ct_static_code_dumped && base){
            ct_static_code_dumped=1;
            /* Existing native path: BinkClose's wrapper returns to RVA 30F738 and
               BinkWait's wrapper returns to RVA 30F875 in Patch 3. Dump the whole
               surrounding movie-player/update region so we can identify the
               retail skip-enabled branch rather than inventing one. */
            ct_dump_code_n("MOVIE_PLAYER_CODE",base+0x0030F640UL,0x00000340UL);
        }
    }else if(frame>ct_last_frame+5 || (ct_last_frame>frame+5)){
        append_text("CUTTRACE10 FRAME_JUMP name=");append_text(ct_movie_name(frames));append_text(" from=");u32hex(b,ct_last_frame);append_text(b);
        append_text(" to=");u32hex(b,frame);append_line(b);
        ct_last_frame=frame;
    }else ct_last_frame=frame;
    mask=ct_key_mask_now();
    if(!ct_key_initialized){ct_key_initialized=1;ct_prev_key_mask=mask;}
    else if(mask!=ct_prev_key_mask){
        append_text("CUTTRACE10 KEY name=");append_text(ct_movie_name(frames));append_text(" mask=");u32hex(b,mask);append_text(b);
        append_text(" frame=");u32hex(b,frame);append_line(b);ct_prev_key_mask=mask;
    }
}
static void ct_close_observe(void *h,DWORD ret,DWORD *entry_sp,DWORD *regs){
    DWORD frames=0,frame=0,base=ct_title_base(),up=0;char b[16];
    if(h){frames=((DWORD*)h)[2];frame=((DWORD*)h)[3];}if(entry_sp)up=entry_sp[3];
    append_text("CUTTRACE10 CLOSE name=");append_text(ct_movie_name(frames));append_text(" h=");u32hex(b,(DWORD)(ULONG_PTR)h);append_text(b);
    append_text(" frame=");u32hex(b,frame);append_text(b);append_text(" frames=");u32hex(b,frames);append_text(b);
    append_text(" binkclose_ret=");u32hex(b,ret);append_text(b);append_text(" rva=");u32hex(b,(base&&ret>=base)?ret-base:0);append_text(b);
    append_text(" upstream=");u32hex(b,up);append_text(b);append_text(" upstream_rva=");u32hex(b,(base&&up>=base)?up-base:0);append_line(b);
    ct_dump_stack(entry_sp);ct_dump_regs(regs);ct_dump_close_owner(regs,h);
    if(up>=64)ct_dump_code_n("CLOSE_UPSTREAM",up-64,160);
    if(h==ct_last_bink){ct_last_bink=0;ct_last_frame=0;}
}
static void ct_gate_observe(DWORD *entry_sp,DWORD *regs){
    DWORD gate=0,outer=0,hv=0,frames=0,frame=0,retal=0,local17=0,v150=0,b1d8=0,b1d9=0,gskip=0,base=ct_title_base();
    DWORD changed=0,periodic=0;char b[16];
    if(!entry_sp||!regs)return;
    /* pushad layout: EDI, ESI, EBP, oldESP, EBX, EDX, ECX, EAX.
       At the patched CALL, EBX is the movie-player object and ESI is the
       outer movie-loop state.  entry_sp[0] is the return address at 30F6FF;
       the caller's pre-CALL ESP is entry_sp+4, so [ESP+17h] is +1Bh here. */
    gate=regs[4];outer=regs[1];retal=regs[7]&0xFFUL;local17=*((BYTE*)entry_sp+0x1B);
    if(gate>=0x00010000UL){
        hv=*(DWORD*)(ULONG_PTR)(gate+0x24);
        if(hv>=0x00010000UL){frames=((DWORD*)(ULONG_PTR)hv)[2];frame=((DWORD*)(ULONG_PTR)hv)[3];}
    }
    if(outer>=0x00010000UL){BYTE *p=(BYTE*)(ULONG_PTR)outer;v150=*(DWORD*)(p+0x150);b1d8=p[0x1D8];b1d9=p[0x1D9];}
    if(base)gskip=*((BYTE*)(ULONG_PTR)(base+0x00D011F8UL));
    ct_gate_sample_counter++;periodic=((ct_gate_sample_counter&0x1FUL)==0);
    changed=!ct_gate_trace_valid || frames!=ct_gate_last_frames || retal!=ct_gate_last_ret_al || local17!=ct_gate_last_local17 ||
            v150!=ct_gate_last_v150 || b1d8!=ct_gate_last_b1d8 || b1d9!=ct_gate_last_b1d9 || gskip!=ct_gate_last_gskip;
    if(changed || retal==0 || periodic){
        append_text("CUTTRACE10 GATE name=");append_text(ct_movie_name(frames));
        append_text(" frame=");u32hex(b,frame);append_text(b);append_text(" frames=");u32hex(b,frames);append_text(b);
        append_text(" al=");u32hex(b,retal);append_text(b);append_text(" gate=");u32hex(b,gate);append_text(b);
        append_text(" hbink=");u32hex(b,hv);append_text(b);append_text(" outer_esi=");u32hex(b,outer);append_text(b);
        append_text(" local17=");u32hex(b,local17);append_text(b);append_text(" v150=");u32hex(b,v150);append_text(b);
        append_text(" b1d8=");u32hex(b,b1d8);append_text(b);append_text(" b1d9=");u32hex(b,b1d9);append_text(b);
        append_text(" gskip=");u32hex(b,gskip);append_line(b);
        if((!ct_gate_code_dumped || retal==0) && ct_gate_orig_target){
            if(!ct_gate_code_dumped){ct_gate_code_dumped=1;ct_dump_code_n("GATE_HELPER_CODE",ct_gate_orig_target,0x00000300UL);}
            if(gate>=0x00010000UL){ct_dump_code_n("GATE_OBJECT",gate,0x00000100UL);}
        }
    }
    ct_gate_trace_valid=1;ct_gate_last_frames=frames;ct_gate_last_ret_al=retal;ct_gate_last_local17=local17;
    ct_gate_last_v150=v150;ct_gate_last_b1d8=b1d8;ct_gate_last_b1d9=b1d9;ct_gate_last_gskip=gskip;
}

/* CUTTRACE10 stage bracketing.
   Trace 06 proved the native close condition is:
       helper AL == 0  (natural EOF)
       OR, while AL == 1, outer movie-loop byte [ESI+1D9] != 0 (skip request).
   The opening movie changed +1D9 from 0 -> 1 on the exact iteration that
   entered the retail close block.  These transparent wrappers bracket the
   three calls immediately before that decision.  This identifies which call
   actually creates the +1D9 transition without changing movie behavior. */
static DWORD ct_stage_aa1_orig_target;
static DWORD ct_stage_aa2_orig_target;
static DWORD ct_stage_input_orig_target;
static DWORD ct_stage_last_frames_aa1;
static DWORD ct_stage_last_frames_aa2;
static DWORD ct_stage_last_frames_input;
static DWORD ct_stage_pre_aa1;
static DWORD ct_stage_pre_aa2;
static DWORD ct_stage_pre_input;

static void ct_stage_observe(DWORD stage,DWORD phase,DWORD *regs){
    DWORD outer=0,b1d9=0,frames=0,frame=0,hv=(DWORD)(ULONG_PTR)ct_last_bink,*last_frames=0,*pre=0;char b[16];
    const char *tag="UNKNOWN";
    if(!regs)return;
    outer=regs[1];
    if(outer>=0x00010000UL)b1d9=*(((BYTE*)(ULONG_PTR)outer)+0x1D9);
    if(hv>=0x00010000UL){frames=((DWORD*)(ULONG_PTR)hv)[2];frame=((DWORD*)(ULONG_PTR)hv)[3];}
    if(stage==1){tag="AA27B0_A";last_frames=&ct_stage_last_frames_aa1;pre=&ct_stage_pre_aa1;}
    else if(stage==2){tag="AA27B0_B";last_frames=&ct_stage_last_frames_aa2;pre=&ct_stage_pre_aa2;}
    else if(stage==3){tag="INPUT_8CA8F0";last_frames=&ct_stage_last_frames_input;pre=&ct_stage_pre_input;}
    if(!last_frames||!pre)return;
    if(phase==0){
        DWORD first=(frames!=*last_frames);*pre=b1d9;
        if(first || b1d9){
            append_text("CUTTRACE10 STAGE name=");append_text(ct_movie_name(frames));append_text(" stage=");append_text(tag);
            append_text(" phase=before frame=");u32hex(b,frame);append_text(b);append_text(" b1d9=");u32hex(b,b1d9);append_text(b);
            append_text(" outer_esi=");u32hex(b,outer);append_line(b);
        }
        *last_frames=frames;
    }else if(b1d9!=*pre || b1d9){
        append_text("CUTTRACE10 STAGE name=");append_text(ct_movie_name(frames));append_text(" stage=");append_text(tag);
        append_text(" phase=after frame=");u32hex(b,frame);append_text(b);append_text(" before=");u32hex(b,*pre);append_text(b);
        append_text(" after=");u32hex(b,b1d9);append_text(b);append_text(" outer_esi=");u32hex(b,outer);append_line(b);
    }
}

__declspec(naked) static void ct_stage_aa1_call(void){__asm{
    pushfd
    pushad
    mov eax,esp
    push eax
    push 0
    push 1
    call ct_stage_observe
    add esp,0Ch
    popad
    popfd
    call dword ptr [ct_stage_aa1_orig_target]
    pushfd
    pushad
    mov eax,esp
    push eax
    push 1
    push 1
    call ct_stage_observe
    add esp,0Ch
    popad
    popfd
    ret
}}
__declspec(naked) static void ct_stage_aa2_call(void){__asm{
    pushfd
    pushad
    mov eax,esp
    push eax
    push 0
    push 2
    call ct_stage_observe
    add esp,0Ch
    popad
    popfd
    call dword ptr [ct_stage_aa2_orig_target]
    pushfd
    pushad
    mov eax,esp
    push eax
    push 1
    push 2
    call ct_stage_observe
    add esp,0Ch
    popad
    popfd
    ret
}}
__declspec(naked) static void ct_stage_input_call(void){__asm{
    pushfd
    pushad
    mov eax,esp
    push eax
    push 0
    push 3
    call ct_stage_observe
    add esp,0Ch
    popad
    popfd
    call dword ptr [ct_stage_input_orig_target]
    pushfd
    pushad
    mov eax,esp
    push eax
    push 1
    push 3
    call ct_stage_observe
    add esp,0Ch
    popad
    popfd
    ret
}}

static int ct_patch_stage_call(BYTE *exe,DWORD site_rva,DWORD expected_target_rva,void *replacement,DWORD *orig,const char *tag){
    BYTE *site;DWORD old,tmp,target;LONG rel,newrel;char b[16];
    if(!exe||!pVirtualProtect||!orig)return 0;site=exe+site_rva;
    if(site[0]!=0xE8){append_text("CUTTRACE10 stage-call opcode mismatch ");append_line(tag);ct_dump_code_n("STAGE_PATCH_MISMATCH",(DWORD)(ULONG_PTR)site,24);return 0;}
    rel=*(LONG*)(site+1);target=(DWORD)(ULONG_PTR)(site+5)+rel;
    if(expected_target_rva && target!=(DWORD)(ULONG_PTR)exe+expected_target_rva){
        append_text("CUTTRACE10 stage-call target mismatch ");append_text(tag);append_text(" got_rva=");u32hex(b,target-(DWORD)(ULONG_PTR)exe);append_text(b);
        append_text(" expected_rva=");u32hex(b,expected_target_rva);append_line(b);return 0;
    }
    if(*orig && *orig!=target){append_text("CUTTRACE10 stage-call original mismatch ");append_line(tag);return 0;}
    *orig=target;newrel=(LONG)((DWORD)(ULONG_PTR)replacement-(DWORD)(ULONG_PTR)(site+5));
    if(!pVirtualProtect(site,5,0x40,&old))return 0;site[0]=0xE8;*(LONG*)(site+1)=newrel;pVirtualProtect(site,5,old,&tmp);
    append_text("CUTTRACE10 stage-call hook ");append_text(tag);append_text(" site_rva=");u32hex(b,site_rva);append_text(b);
    append_text(" target_rva=");u32hex(b,target-(DWORD)(ULONG_PTR)exe);append_line(b);return 1;
}

__declspec(naked) static void ct_gate_call(void){__asm{
    /* Entered as the replacement for the title's original CALL.  Invoke the
       original helper first, then preserve its complete integer result while
       the observer records the exact branch inputs. */
    call dword ptr [ct_gate_orig_target]
    pushfd
    pushad
    mov edx,esp
    lea ecx,[esp+24h]
    push edx
    push ecx
    call ct_gate_observe
    add esp,8
    popad
    popfd
    ret
}}
static int ct_patch_gate_call(BYTE *exe){
    BYTE *site;DWORD old,tmp,target;LONG rel,newrel;char b[16];
    if(!exe||!pVirtualProtect)return 0;site=exe+0x0030F6FAUL;
    /* Patch 3 retail bytes: call 0x00332300 (module-relative). */
    if(site[0]!=0xE8 || site[1]!=0x01 || site[2]!=0x2C || site[3]!=0x02 || site[4]!=0x00){
        append_line("CUTTRACE10 gate-call bytes mismatch; inline hook not installed");
        ct_dump_code_n("GATE_PATCH_MISMATCH",(DWORD)(ULONG_PTR)site,32);return 0;
    }
    rel=*(LONG*)(site+1);target=(DWORD)(ULONG_PTR)(site+5)+rel;ct_gate_orig_target=target;
    newrel=(LONG)((DWORD)(ULONG_PTR)ct_gate_call-(DWORD)(ULONG_PTR)(site+5));
    if(!pVirtualProtect(site,5,0x40,&old))return 0;site[0]=0xE8;*(LONG*)(site+1)=newrel;pVirtualProtect(site,5,old,&tmp);
    append_text("CUTTRACE10 gate-call hook site_rva=");u32hex(b,0x0030F6FAUL);append_text(b);
    append_text(" target_rva=");u32hex(b,target-(DWORD)(ULONG_PTR)exe);append_line(b);return 1;
}

__declspec(naked) static void ct_bink_wait_tail(void){__asm{
    pushfd
    pushad
    /* pushad layout at ESP: EDI,ESI,EBP,oldESP,EBX,EDX,ECX,EAX, then EFLAGS.
       Original ret/HBINK remain at +24h/+28h. */
    mov edx,esp
    lea ecx,[esp+24h]
    mov eax,dword ptr [esp+24h]
    mov ebx,dword ptr [esp+28h]
    push edx
    push ecx
    push eax
    push ebx
    call ct_wait_observe
    add esp,10h
    popad
    popfd
    jmp dword ptr [ct_orig_bink_wait_addr]
}}
__declspec(naked) static void ct_bink_close_tail(void){__asm{
    pushfd
    pushad
    mov edx,esp
    lea ecx,[esp+24h]
    mov eax,dword ptr [esp+24h]
    mov ebx,dword ptr [esp+28h]
    push edx
    push ecx
    push eax
    push ebx
    call ct_close_observe
    add esp,10h
    popad
    popfd
    jmp dword ptr [ct_orig_bink_close_addr]
}}


/* CUTTRACE10 exact writer execution tracing.
   REFSCAN08 exposed two concrete +0x1D9=1 writers:
     RVA 0x003120C0: tiny thiscall setter, mov byte ptr [ecx+1D9],1; ret
     RVA 0x00312610: conditional inline writer, mov byte ptr [ebp+1D9],1
   Patch only those exact seven-byte MOV instructions with a CALL + 2 NOPs.
   The naked wrappers perform the same byte write, preserve EFLAGS/registers,
   log the object/movie/caller, and return to the next original instruction. */
/* CUTTRACE10 branch probe for the call immediately before the inline +1D9
   writer.  Retail bytes at RVA 0x312603 are:
       call RVA 0x331870
       cmp eax,[title+0x1542E40]
       jb  AA2629
       mov byte ptr [ebp+1D9],1
   The wrapper calls the original helper first, then observes EAX and the exact
   movie-player/input state without altering the branch result. */
static DWORD ct_probe10_orig_target;
static DWORD ct_probe10_hits;
static DWORD ct_probe10_installed;

static void ct_probe10_observe(DWORD *entry_sp,DWORD *regs){
    DWORD base=ct_title_base(),obj=0,hv=(DWORD)(ULONG_PTR)ct_last_bink,frames=0,frame=0;
    DWORD eaxret=0,threshold=0,b1d8=0,b1d9=0,bl=0,stack10=0,key=ct_key_mask_now();char b[16];
    if(!regs)return;
    obj=regs[2];eaxret=regs[7];bl=regs[4]&0xFFUL;
    if(base)threshold=*(DWORD*)(ULONG_PTR)(base+0x01542E40UL);
    if(obj>=0x00010000UL){BYTE *q=(BYTE*)(ULONG_PTR)obj;b1d8=q[0x1D8];b1d9=q[0x1D9];}
    if(hv>=0x00010000UL){frames=((DWORD*)(ULONG_PTR)hv)[2];frame=((DWORD*)(ULONG_PTR)hv)[3];}
    /* entry_sp[0] is the patched CALL return (AA2608).  The caller's pre-CALL
       ESP is entry_sp+4, therefore its byte local [ESP+10h] is +14h here. */
    if(entry_sp)stack10=*(((BYTE*)entry_sp)+0x14);
    ct_probe10_hits++;
    append_text("CUTTRACE10 PROBE_AA2603 hit=");u32hex(b,ct_probe10_hits);append_text(b);
    append_text(" name=");append_text(ct_movie_name(frames));append_text(" frame=");u32hex(b,frame);append_text(b);
    append_text(" eax=");u32hex(b,eaxret);append_text(b);append_text(" threshold=");u32hex(b,threshold);append_text(b);
    append_text(" pass_ge=");append_text(eaxret>=threshold?"1":"0");
    append_text(" obj=");u32hex(b,obj);append_text(b);append_text(" b1d8=");u32hex(b,b1d8);append_text(b);
    append_text(" b1d9=");u32hex(b,b1d9);append_text(b);append_text(" bl=");u32hex(b,bl);append_text(b);
    append_text(" stack10=");u32hex(b,stack10);append_text(b);append_text(" keymask=");u32hex(b,key);append_line(b);
}

__declspec(naked) static void ct_probe10_call(void){__asm{
    call dword ptr [ct_probe10_orig_target]
    pushfd
    pushad
    mov edx,esp
    lea ecx,[esp+24h]
    push edx
    push ecx
    call ct_probe10_observe
    add esp,8
    popad
    popfd
    ret
}}

static DWORD ct_writer09_setter_hits;
static DWORD ct_writer09_cond_hits;
static DWORD ct_writer09_setter_installed;
static DWORD ct_writer09_cond_installed;

static void ct_writer09_observe(DWORD kind,DWORD obj,DWORD caller,DWORD before){
    DWORD h=0,frames=0,frame=0,base=ct_title_base();char b[16];
    if(obj>=0x00010000UL){
        h=*(DWORD*)(ULONG_PTR)(obj+0x24);
        if(h>=0x00010000UL){frames=((DWORD*)(ULONG_PTR)h)[2];frame=((DWORD*)(ULONG_PTR)h)[3];}
    }
    append_text("CUTTRACE10 WRITER kind=");append_text(kind==1?"SETTER_AA20C0":"INLINE_AA2610");
    append_text(" obj=");u32hex(b,obj);append_text(b);
    append_text(" caller=");u32hex(b,caller);append_text(b);
    append_text(" caller_rva=");u32hex(b,(base&&caller>=base)?caller-base:0);append_text(b);
    append_text(" name=");append_text(ct_movie_name(frames));
    append_text(" frame=");u32hex(b,frame);append_text(b);
    append_text(" frames=");u32hex(b,frames);append_text(b);
    append_text(" before=");u32hex(b,before);append_text(b);
    append_text(" after=0x00000001");append_text(" h=");u32hex(b,h);append_line(b);
}

__declspec(naked) static void ct_writer09_setter_call(void){__asm{
    /* Called from patched AA20C0.  Original method ECX is intact; the patched
       CALL return is on top of the original method caller return. */
    pushfd
    pushad
    mov eax,dword ptr [esp+18h]      /* saved ECX / movie-player object */
    mov edx,dword ptr [esp+28h]      /* original method caller return */
    movzx ecx,byte ptr [eax+1D9h]
    mov byte ptr [eax+1D9h],1
    push ecx
    push edx
    push eax
    push 1
    call ct_writer09_observe
    add esp,10h
    popad
    popfd
    ret
}}

__declspec(naked) static void ct_writer09_cond_call(void){__asm{
    /* Called from patched AA2610.  Original object lives in EBP. */
    pushfd
    pushad
    mov eax,dword ptr [esp+08h]      /* saved EBP / movie-player object */
    xor edx,edx                     /* inline writer has a fixed site; no synthetic caller */
    movzx ecx,byte ptr [eax+1D9h]
    mov byte ptr [eax+1D9h],1
    push ecx
    push edx
    push eax
    push 2
    call ct_writer09_observe
    add esp,10h
    popad
    popfd
    ret
}}

static int ct_patch_writer09(BYTE *exe,DWORD rva,BYTE modrm,void *wrapper,const char *tag){
    BYTE *site;BYTE expect[7]={0xC6,0,0xD9,0x01,0x00,0x00,0x01};DWORD old,tmp;LONG rel;char b[16];
    if(!exe||!pVirtualProtect)return 0;site=exe+rva;expect[1]=modrm;
    for(int i=0;i<7;i++)if(site[i]!=expect[i]){
        append_text("CUTTRACE10 writer bytes mismatch ");append_text(tag);append_text(" rva=");u32hex(b,rva);append_line(b);
        ct_dump_code_n("WRITER_PATCH_MISMATCH",(DWORD)(ULONG_PTR)site,32);return 0;
    }
    rel=(LONG)((DWORD)(ULONG_PTR)wrapper-(DWORD)(ULONG_PTR)(site+5));
    if(!pVirtualProtect(site,7,0x40,&old))return 0;
    site[0]=0xE8;*(LONG*)(site+1)=rel;site[5]=0x90;site[6]=0x90;
    pVirtualProtect(site,7,old,&tmp);
    append_text("CUTTRACE10 writer hook ");append_text(tag);append_text(" rva=");u32hex(b,rva);append_line(b);return 1;
}

/* Scan for direct CALL/JMP users and raw function-pointer references to the
   dedicated +1D9 setter/reset helpers.  This can expose permission/input
   dispatch callers even if the runtime setter is reached indirectly. */
static DWORD ct_targetscan09_done;
static void ct_targetscan09(BYTE *exe){
    BYTE *ntp,*sec;WORD nsec,opt;DWORD si,j,vs,va,raw,sz,chars,calls=0,ptrs=0;char b[16];
    DWORD setva,resetva;
    if(ct_targetscan09_done||!exe)return;ct_targetscan09_done=1;
    setva=(DWORD)(ULONG_PTR)(exe+0x003120C0UL);resetva=(DWORD)(ULONG_PTR)(exe+0x003120B0UL);
    ntp=exe+((DOS_HDR_LITE*)exe)->e_lfanew;if(*(DWORD*)ntp!=0x4550){append_line("CUTTRACE10 TARGETSCAN bad PE");return;}
    nsec=*(WORD*)(ntp+6);opt=*(WORD*)(ntp+20);sec=ntp+24+opt;
    for(si=0;si<nsec;si++,sec+=40){
        vs=*(DWORD*)(sec+8);va=*(DWORD*)(sec+12);raw=*(DWORD*)(sec+16);chars=*(DWORD*)(sec+36);
        sz=vs?vs:raw;if(raw>sz)sz=raw;if(sz<8)continue;
        for(j=0;j+5<=sz;j++){BYTE *q=exe+va+j;DWORD qa=(DWORD)(ULONG_PTR)q;
            if((chars&0x20000000UL) && (q[0]==0xE8 || q[0]==0xE9)){
                DWORD t=qa+5+*(LONG*)(q+1);
                if(t==setva||t==resetva){DWORD start=qa>=32?qa-32:qa;calls++;
                    append_text("CUTTRACE10 TARGET_CALL kind=");append_text(t==setva?"SETTER":"RESET");
                    append_text(" site=");u32hex(b,qa);append_text(b);append_text(" site_rva=");u32hex(b,qa-(DWORD)(ULONG_PTR)exe);append_text(b);
                    append_text(" op=");u32hex(b,q[0]);append_line(b);if(calls<=32)ct_dump_code_n("TARGET_CALL_CODE",start,96);
                }
            }
            if(*(DWORD*)q==setva || *(DWORD*)q==resetva){DWORD start=qa>=24?qa-24:qa;ptrs++;
                append_text("CUTTRACE10 TARGET_PTR kind=");append_text(*(DWORD*)q==setva?"SETTER":"RESET");
                append_text(" addr=");u32hex(b,qa);append_text(b);append_text(" rva=");u32hex(b,qa-(DWORD)(ULONG_PTR)exe);append_line(b);
                if(ptrs<=32)ct_dump_code_n("TARGET_PTR_BYTES",start,64);
            }
        }
    }
    append_text("CUTTRACE10 TARGETSCAN_DONE calls=");u32hex(b,calls);append_text(b);append_text(" ptrs=");u32hex(b,ptrs);append_line(b);
}

/* CUTTRACE10 static x86 reference scan for movie-loop byte +0x1D9.
   Trace 07 proved +0x1D9 is already set before AA27B0_B/INPUT_8CA8F0 on the
   opening movie's accepted skip frame, so the writer is upstream/out-of-band.
   Rather than perturbing execution with page guards, scan executable PE
   sections once and dump every direct disp32 reference to 0x000001D9. */
static DWORD ct_refscan08_done;
static void ct_refscan08(BYTE *exe){
    BYTE *ntp,*sec;WORD nsec,opt;DWORD si,j,vs,va,raw,sz,chars,count=0,total=0;char b[16];
    if(ct_refscan08_done||!exe)return;ct_refscan08_done=1;
    ntp=exe+((DOS_HDR_LITE*)exe)->e_lfanew;if(*(DWORD*)ntp!=0x4550){append_line("CUTTRACE10 REFSCAN bad PE");return;}
    nsec=*(WORD*)(ntp+6);opt=*(WORD*)(ntp+20);sec=ntp+24+opt;
    for(si=0;si<nsec;si++,sec+=40){
        vs=*(DWORD*)(sec+8);va=*(DWORD*)(sec+12);raw=*(DWORD*)(sec+16);chars=*(DWORD*)(sec+36);
        if(!(chars&0x20000000UL))continue;sz=vs?vs:raw;if(raw>sz)sz=raw;if(sz<8)continue;
        for(j=0;j+4<sz;j++){BYTE *q=exe+va+j;
            if(q[0]==0xD9 && q[1]==0x01 && q[2]==0x00 && q[3]==0x00){
                DWORD a=(DWORD)(ULONG_PTR)q,base=(a>=24)?a-24:a;count++;
                append_text("CUTTRACE10 REF1D9 hit=");u32hex(b,count);append_text(b);append_text(" disp_addr=");u32hex(b,a);append_text(b);
                append_text(" disp_rva=");u32hex(b,a-(DWORD)(ULONG_PTR)exe);append_text(b);append_text(" preop=");
                u32hex(b,(a>=2)?*(WORD*)(ULONG_PTR)(a-2):0);append_line(b);
                if(count<=48)ct_dump_code_n("REF1D9_CODE",base,64);
            }
        }
        total+=sz;
    }
    append_text("CUTTRACE10 REFSCAN_DONE hits=");u32hex(b,count);append_text(b);append_text(" exec_bytes=");u32hex(b,total);append_line(b);
}

/* MENUHANG12 lightweight startup-movie close marker. */
static void mh12_movie_close(void *h){
    DWORD frames=0,frame=0,now=mh12_now();char a[16],b[16];
    if(h){frames=((DWORD*)h)[2];frame=((DWORD*)h)[3];}
    u32hex(a,frames);u32hex(b,frame);
    append_text("MENU12 MOVIE_CLOSE name=");append_text(ct_movie_name(frames));append_text(" frames=");append_text(a);append_text(" frame=");append_line(b);
    if(frames==0x00000A3DUL){
        g_mh12_active=1;g_mh12_epoch=now;g_mh12_last_event=now;g_mh12_last_heartbeat=0;
        g_mh12_render_count=0;g_mh12_input_count=0;g_mh12_prop_count=0;g_mh12_f10_down=0;g_mh14_dumped=0;g_mh14_overflow=0;g_mh19_stop=0;g_mh19_pulse_count=0;g_mh19_wait_count=0;g_mh19_wait_overflow=0;g_mh19_count_key=0xFFFFFFFFUL;g_mh19_visits_for_count=0;g_mh40_count=0;g_mh40_overflow=0;g_mh40_init=0;g_mh40_dumped=0;mem_zero(g_mh40_h0,sizeof(g_mh40_h0));mem_zero(g_mh40_h1,sizeof(g_mh40_h1));mem_zero(g_mh40_child,sizeof(g_mh40_child));mem_zero(g_mh40_ptr,sizeof(g_mh40_ptr));mem_zero(g_mh40_have,sizeof(g_mh40_have));
        append_line("MENU12 EPOCH opening_en_us_close t_ms=0");
    }
}
__declspec(naked) static void mh12_bink_close_tail(void){__asm{
    pushfd
    pushad
    mov eax,dword ptr [esp+28h]
    push eax
    call mh12_movie_close
    add esp,4
    popad
    popfd
    jmp dword ptr [ct_orig_bink_close_addr]
}}

static DWORD mh12_orig_sleep_addr,mh12_orig_wait1_addr,mh12_orig_wait1ex_addr,mh12_orig_waitm_addr,mh12_orig_waitmex_addr;
static void mh12_wait_log(const char *kind,DWORD caller,DWORD requested,DWORD actual,DWORD result){
    char a[16],b[16],c[16],d[16],e[16],f[16];DWORD now=mh12_now(),base=ct_title_base();
    if(!mh12_in_window(now) || actual<500UL)return;
    u32dec(a,now-g_mh12_epoch);u32dec(b,requested);u32dec(c,actual);u32hex(d,caller);u32hex(e,result);u32hex(f,(base&&caller>=base)?caller-base:0);
    append_text("MENU12 WAIT t_ms=");append_text(a);append_text(" kind=");append_text(kind);append_text(" req_ms=");append_text(b);append_text(" actual_ms=");append_text(c);append_text(" caller=");append_text(d);append_text(" caller_rva=");append_text(f);append_text(" result=");append_line(e);
}
static void STDCALL mh12_Sleep(DWORD ms){
    DWORD a=mh12_now(),caller=(DWORD)(ULONG_PTR)__builtin_return_address(0);
    ((void (STDCALL*)(DWORD))(ULONG_PTR)mh12_orig_sleep_addr)(ms);
    mh12_wait_log("Sleep",caller,ms,mh12_now()-a,0);
}
static DWORD STDCALL mh12_WaitForSingleObject(HANDLE h,DWORD ms){
    DWORD a=mh12_now(),caller=(DWORD)(ULONG_PTR)__builtin_return_address(0),r;
    r=((DWORD (STDCALL*)(HANDLE,DWORD))(ULONG_PTR)mh12_orig_wait1_addr)(h,ms);
    mh12_wait_log("WaitForSingleObject",caller,ms,mh12_now()-a,r);return r;
}
static DWORD STDCALL mh12_WaitForSingleObjectEx(HANDLE h,DWORD ms,BOOL alertable){
    DWORD a=mh12_now(),caller=(DWORD)(ULONG_PTR)__builtin_return_address(0),r;
    r=((DWORD (STDCALL*)(HANDLE,DWORD,BOOL))(ULONG_PTR)mh12_orig_wait1ex_addr)(h,ms,alertable);
    mh12_wait_log("WaitForSingleObjectEx",caller,ms,mh12_now()-a,r);return r;
}
/* MENUHANG13: target the only two multi-second waits observed before Press Start.
   Trace12 identified the retail caller at Shadowrun.exe RVA 0x005DAD63. */
static HANDLE g_mh13_wait_handles[8];
static DWORD g_mh13_wait_n;
static DWORD g_mh13_dumped_code;
static DWORD mh13_orig_setevent_addr;

static void mh13_log_handle_state(const char *tag,DWORD idx,HANDLE h){
    char a[16],b[16],c[16],d[16];DWORD ec=0,tid=0,isthr=0;
    if(pGetExitCodeThread && pGetExitCodeThread(h,&ec))isthr=1;
    if(isthr && pGetThreadId)tid=pGetThreadId(h);
    u32dec(a,idx);u32hex(b,(DWORD)(ULONG_PTR)h);u32dec(c,isthr);u32hex(d,ec);
    append_text("MENU13 ");append_text(tag);append_text(" idx=");append_text(a);
    append_text(" h=");append_text(b);append_text(" is_thread=");append_text(c);
    append_text(" exit=");append_text(d);
    if(isthr){u32dec(c,tid);append_text(" tid=");append_text(c);}
    append_line("");
}
static DWORD STDCALL mh12_WaitForMultipleObjects(DWORD n,const HANDLE *hs,BOOL all,DWORD ms){
    DWORD a=mh12_now(),caller=(DWORD)(ULONG_PTR)__builtin_return_address(0),r,now,base=ct_title_base(),rva=(base&&caller>=base)?caller-base:0,i,lim;
    int target=mh12_in_window(a) && rva==0x005DAD63UL;
    if(target){
        char b[16],c[16],d[16],e[16];
        g_mh13_wait_n=(n<8)?n:8;
        for(i=0;i<g_mh13_wait_n;i++)g_mh13_wait_handles[i]=hs?hs[i]:0;
        u32dec(b,a-g_mh12_epoch);u32dec(c,n);u32dec(d,(DWORD)all);u32dec(e,ms);
        append_text("MENU13 TARGET_WAIT_BEGIN t_ms=");append_text(b);append_text(" n=");append_text(c);
        append_text(" all=");append_text(d);append_text(" timeout=");append_line(e);
        lim=(n<8)?n:8;for(i=0;i<lim;i++)mh13_log_handle_state("HANDLE_BEFORE",i,hs[i]);
        if(!g_mh13_dumped_code){g_mh13_dumped_code=1;ct_dump_code_n("MENU13_TARGET_CODE",caller-192,384);}
    }
    r=((DWORD (STDCALL*)(DWORD,const HANDLE*,BOOL,DWORD))(ULONG_PTR)mh12_orig_waitm_addr)(n,hs,all,ms);
    now=mh12_now();
    if(target){
        char b[16],c[16],d[16],e[16];
        DWORD idx=(r<0x00000080UL)?r:0xFFFFFFFFUL;
        u32dec(b,now-g_mh12_epoch);u32dec(c,now-a);u32hex(d,r);u32hex(e,idx);
        append_text("MENU13 TARGET_WAIT_END t_ms=");append_text(b);append_text(" dur_ms=");append_text(c);
        append_text(" result=");append_text(d);append_text(" index=");append_line(e);
        lim=(n<8)?n:8;for(i=0;i<lim;i++)mh13_log_handle_state("HANDLE_AFTER",i,hs[i]);
    }else{
        mh12_wait_log("WaitForMultipleObjects",caller,ms,now-a,r);
    }
    return r;
}
static BOOL STDCALL mh13_SetEvent(HANDLE h){
    DWORD caller=(DWORD)(ULONG_PTR)__builtin_return_address(0),base=ct_title_base(),i,now=mh12_now();
    if(mh12_in_window(now)){
        for(i=0;i<g_mh13_wait_n;i++)if(g_mh13_wait_handles[i]==h){
            char a[16],b[16],c[16],d[16];
            u32dec(a,now-g_mh12_epoch);u32dec(b,i);u32hex(c,(DWORD)(ULONG_PTR)h);u32hex(d,(base&&caller>=base)?caller-base:0);
            append_text("MENU13 SETEVENT t_ms=");append_text(a);append_text(" idx=");append_text(b);
            append_text(" h=");append_text(c);append_text(" caller_rva=");append_line(d);
            break;
        }
    }
    return ((BOOL (STDCALL*)(HANDLE))(ULONG_PTR)mh13_orig_setevent_addr)(h);
}
static DWORD STDCALL mh12_WaitForMultipleObjectsEx(DWORD n,const HANDLE *hs,BOOL all,DWORD ms,BOOL alertable){
    DWORD a=mh12_now(),caller=(DWORD)(ULONG_PTR)__builtin_return_address(0),r;
    r=((DWORD (STDCALL*)(DWORD,const HANDLE*,BOOL,DWORD,BOOL))(ULONG_PTR)mh12_orig_waitmex_addr)(n,hs,all,ms,alertable);
    mh12_wait_log("WaitForMultipleObjectsEx",caller,ms,mh12_now()-a,r);return r;
}

static int ct_patch_iat(DWORD *slot,void *replacement,DWORD *orig){
    DWORD old,tmp;if(!slot||!replacement||!orig||!pVirtualProtect)return 0;
    if(*slot==(DWORD)(ULONG_PTR)replacement)return 1;*orig=*slot;if(!*orig)return 0;
    if(!pVirtualProtect(slot,4,0x40,&old))return 0;*slot=(DWORD)(ULONG_PTR)replacement;pVirtualProtect(slot,4,old,&tmp);return 1;
}
/* HD17: Native Skip 11 is active for regular movies, but Credits retains the
   retail input guard.  BinkOpen returns before the new movie's playback loop;
   this is an early and deterministic place to select the appropriate mode.
   Do NOT inspect the BinkOpen filename: the game may provide memory data. */
static int ct_set_native_skip11(DWORD fast,const char *reason){
    BYTE *exe=(BYTE*)find_module("Shadowrun.exe"),*site;DWORD old,tmp;WORD have,want;
    if(!exe||!pVirtualProtect)return 0;
    /* Retail Patch 3 movie-input delay gate:
         RVA 0x312608  cmp eax,[title+0x1542E40]
         RVA 0x31260E  jb  RVA 0x312629
         RVA 0x312610  mov byte ptr [ebp+0x1D9],1
       Trace 10 proved the threshold is 600 for logo_pc.bik, 270 for
       notices_us.bik, and 0 for opening_en_us.bik.  NOP only the JB so an
       accepted input follows the existing native +0x1D9 skip/cleanup path. */
    site=exe+0x0031260EUL;
    /* The CMP at site-6 is `3B 05 <absolute VA>`.  The 4-byte absolute
       operand is PE-relocated when Shadowrun.exe is rebased by ASLR, so do
       not compare those relocation-sensitive bytes.  Verify the opcodes and
       the stable branch/body around the patch point instead. */
    have=*(volatile WORD*)site;
    want=fast?0x9090U:0x1972U; /* LE: NOP/NOP or JB +19h */
    if(site[-6]!=0x3B || site[-5]!=0x05 ||
       (have!=0x1972U && have!=0x9090U) ||
       site[2]!=0xC6 || site[3]!=0x85 || site[4]!=0xD9 || site[5]!=0x01 ||
       site[6]!=0x00 || site[7]!=0x00 || site[8]!=0x01){
        append_line("HD17 SKIP_GATE verification failed; no changes made");
        ct_dump_code_n("CUTSKIP11_MISMATCH",(DWORD)(ULONG_PTR)(site-16),48);
        return 0;
    }
    if(have==want)return 1;
    if(!pVirtualProtect(site,2,0x40,&old)){
        append_line("HD17 SKIP_GATE VirtualProtect failed; previous mode retained");
        return 0;
    }
    /* The two-byte aligned store changes both instructions together. */
    *(volatile WORD*)site=want;
    pVirtualProtect(site,2,old,&tmp);
    append_text("HD17 SKIP_GATE mode=");append_text(fast?"fast":"retail");
    append_text(" reason=");append_line(reason);
    return 1;
}

static void *STDCALL ct_bink_open_hd17(const void *src,DWORD flags){
    void *h;
    DWORD frames;char b[16];
    if(!ct_orig_bink_open_addr)return 0;
    h=((void *(STDCALL*)(const void *,DWORD))(ULONG_PTR)ct_orig_bink_open_addr)(src,flags);
    if(!h)return h;
    /* The Bink header fields are: width, height, total_frames, current_frame.
       The working HD16 trace confirms the Credits stream has 0x1518 frames. */
    frames=((DWORD*)h)[2];
    if(frames==0x00001518UL){
        append_line("HD17 BINKOPEN credits=5400 frames; retail skip guard selected");
        ct_set_native_skip11(0,"credits_5400_frames");
    }else{
        u32hex(b,frames);
        append_text("HD17 BINKOPEN other_movie frames=");append_line(b);
        ct_set_native_skip11(1,"non_credits_movie");
    }
    return h;
}


/* ----- TITLE199.16.3: stable title restore -----
   Candidates 50-52 proved that shortening the retail title readiness timer
   can let the player reach later session/match startup before all retail title
   initialization has completed.  Restore the title sequence completely:
     - authored start remains Copyright frame 0 (owner+0x68)
     - native readiness timer remains retail 5000 ms (0x1388)
     - no post-writer PRESS ANY KEY alpha clamp is armed
   Only Native Skip 11 remains, with an ASLR-safe verifier. */
static DWORD ct_verify_retail_title53(BYTE *exe){
    BYTE *frame,*timer;char b[16];
    if(!exe)return 0;
    frame=exe+0x00028B97UL; /* 8B 46 68 */
    timer=exe+0x00028BA5UL; /* 68 88 13 00 00 */
    if(frame[0]!=0x8B || frame[1]!=0x46 || frame[2]!=0x68 ||
       timer[0]!=0x68 || timer[1]!=0x88 || timer[2]!=0x13 || timer[3]!=0x00 || timer[4]!=0x00){
        append_line("TITLE53 retail title bytes unexpected; no title patch applied");
        ct_dump_code_n("TITLE53_RETAIL_MISMATCH",(DWORD)(ULONG_PTR)(exe+0x00028B80UL),80);
        return 0;
    }
    u32hex(b,0x00028B99UL);append_text("TITLE53 retail title start verified rva=");append_text(b);append_line(" value=68 (Copyright frame 0)");
    u32hex(b,0x00028BA6UL);append_text("TITLE53 retail title timer verified rva=");append_text(b);append_line(" value=00001388 (5000ms)");
    return 1;
}

#include "hd58_native_pink.inc"

static void cs_install(void){
    BYTE *exe,*ntp;DWORD *dd,ir;IMPORT_DESC_LITE *id;HMODULE user;DWORD patched=0,closehook=0,openhook=0,title53=0;
    if(ct_hooks_installed)return;
    if(!pVirtualProtect&&!init_kernel())return;
    user=find_module("user32.dll");if(user&&!pGetAsyncKeyState)pGetAsyncKeyState=(PFN_GetAsyncKeyState)pe_getproc(user,"GetAsyncKeyState");
    exe=(BYTE*)find_module("Shadowrun.exe");if(!exe)return;
    h56_install();
    title53=ct_verify_retail_title53(exe);
    ntp=exe+((DOS_HDR_LITE*)exe)->e_lfanew;
    if(*(DWORD*)ntp==0x4550){
        dd=(DWORD*)(ntp+24+96);ir=dd[2];
        if(ir){
            id=(IMPORT_DESC_LITE*)(exe+ir);
            while(id->Name){
                DWORD *names=id->OriginalFirstThunk?(DWORD*)(exe+id->OriginalFirstThunk):0;
                DWORD *iat=(DWORD*)(exe+id->FirstThunk);DWORD i=0;
                if(names){
                    while(names[i]){DWORD v=names[i];if(!(v&0x80000000UL)){const char *nm=(const char*)(exe+(v&0x7FFFFFFFUL)+2);
                        if(cs_import_name_is(nm,"BinkClose"))closehook=ct_patch_iat(&iat[i],(void*)mh12_bink_close_tail,&ct_orig_bink_close_addr);
                        if(cs_import_name_is(nm,"BinkOpen"))openhook=ct_patch_iat(&iat[i],(void*)ct_bink_open_hd17,&ct_orig_bink_open_addr);
                    }i++;}
                }
                id++;
            }
        }
    }
    /* Fail closed: without the BinkOpen observer, leave the retail branch
       intact rather than risking another Credits regression. */
    if(openhook)patched=ct_set_native_skip11(1,"initial_startup");
    if(patched){
        ct_hooks_installed=1;
        append_line("HD17 199.25.17 selective NativeSkip11; Credits protected by BinkOpen frame check");
        append_text("TITLE199.16.4 true stable retail title restore active close=");append_line(closehook?"1":"0");
        append_text("TITLE53 retail title verification=");append_line(title53?"1":"0");
        append_line("TITLE54 no title acceleration; no XUI page traps; frame 0 + native 5000ms readiness");
    }else{
        append_line("HD17 NativeSkip11 install skipped; BinkOpen gate unavailable or unsupported retail bytes");
    }
}

static DWORD g_send_log_count=0, g_wsa_send_log_count=0, g_xnaddr_log_count=0, g_translate_log_count=0;
static WORD g_local_bound_port_net=0;
static DWORD g_local_instance_tag=0;

#include "modding_mu1.inc"
#include "dxvk_interval.inc"
#include "refresh_rate1.inc"
#include "keyboard_defaults1.inc"
static DWORD local_instance_tag(void){
    if(!g_local_instance_tag){
        if(!pGetCurrentProcessId) init_kernel();
        g_local_instance_tag=pGetCurrentProcessId?pGetCurrentProcessId():1;
        if(!g_local_instance_tag)g_local_instance_tag=1;
    }
    return g_local_instance_tag;
}



EXPORT BOOL STDCALL DllMain(HMODULE h,DWORD reason,void*reserved){ (void)h;(void)reserved; if(reason==1){ trace_line("DLL_PROCESS_ATTACH"); mu1_install(); dxvk_update_legacy(); rr1_install(); kd1_install(); cs_install(); } return 1; }

/* winsock dynamic signatures */
typedef INT (STDCALL *P_WSAStartup)(WORD,void*); typedef INT (STDCALL *P_WSACleanup)(void);
typedef SOCKET (STDCALL *P_socket)(INT,INT,INT); typedef INT (STDCALL *P_closesocket)(SOCKET);
typedef INT (STDCALL *P_ioctlsocket)(SOCKET,LONG,DWORD*); typedef INT (STDCALL *P_setsockopt)(SOCKET,INT,INT,const char*,INT);
typedef INT (STDCALL *P_getsockname)(SOCKET,void*,INT*); typedef INT (STDCALL *P_bind)(SOCKET,const void*,INT); typedef INT (STDCALL *P_connect)(SOCKET,const void*,INT);
typedef INT (STDCALL *P_sendto)(SOCKET,const char*,INT,INT,const void*,INT); typedef INT (STDCALL *P_recvfrom)(SOCKET,char*,INT,INT,void*,INT*);
typedef INT (STDCALL *P_WSAGetLastError)(void); typedef HANDLE (STDCALL *P_WSACreateEvent)(void); typedef BOOL (STDCALL *P_WSACloseEvent)(HANDLE);
typedef BOOL (STDCALL *P_WSASetEvent)(HANDLE); typedef BOOL (STDCALL *P_WSAResetEvent)(HANDLE); typedef DWORD (STDCALL *P_WSAWaitForMultipleEvents)(DWORD,const HANDLE*,BOOL,DWORD,BOOL);
typedef DWORD (STDCALL *P_htonl)(DWORD); typedef DWORD (STDCALL *P_ntohl)(DWORD); typedef WORD (STDCALL *P_htons)(WORD); typedef WORD (STDCALL *P_ntohs)(WORD);
typedef INT (STDCALL *P_WSARecvFrom)(SOCKET,void*,DWORD,DWORD*,DWORD*,void*,INT*,void*,void*);
typedef INT (STDCALL *P_WSASendTo)(SOCKET,void*,DWORD,DWORD*,DWORD,const void*,INT,void*,void*);
typedef BOOL (STDCALL *P_WSAGetOverlappedResult)(SOCKET,void*,DWORD*,BOOL,DWORD*);
typedef DWORD (STDCALL *P_inet_addr)(const char*);
typedef struct { char *h_name; char **h_aliases; short h_addrtype; short h_length; char **h_addr_list; } SR_HOSTENT;
typedef SR_HOSTENT* (STDCALL *P_gethostbyname)(const char*);

#define RESOLVE(type,var,name) static type var; if(!var)var=(type)wsproc(name); if(!var)return SOCKET_ERROR


/* ----- localhost XNet-style virtual peer addresses -----
   Shadowrun should see each peer as a distinct IN_ADDR, even when multiple
   instances share 127.0.0.1.  We derive a stable virtual 127.77.x.y address
   from the peer's network-order UDP port, and translate only at Winsock edge.
*/
static DWORD virtual_ip_for_port_net(WORD portNet){
    WORD hp=(WORD)((portNet>>8)|(portNet<<8));
    BYTE p_hi=(BYTE)(hp>>8);
    BYTE p_lo=(BYTE)hp;
    /* IN_ADDR is stored in network byte order in memory: 127.77.hi.lo */
    return ((DWORD)p_lo<<24) | ((DWORD)p_hi<<16) | ((DWORD)77<<8) | 127UL;
}

static int is_virtual_peer_ip(DWORD ip){
    BYTE *b=(BYTE*)&ip;
    /* 127.77.x.y is the original same-PC/port-derived namespace.
       127.78.x.y is selector165's real-LAN peer namespace. */
    return b[0]==127 && (b[1]==77 || b[1]==78);
}

static DWORD physical_loopback_ip(void){
    return 0x0100007FUL; /* 127.0.0.1 */
}

/* selector171: detect non-routable IPv4 endpoints returned by a directory
   running behind the same NAT as the host.  In that topology a hairpin
   registration can appear to the local directory as the gateway/LAN address
   even though an Internet client must target the configured public directory
   IP. */
static int ipv4_is_private_or_local(DWORD ip){
    const BYTE *b=(const BYTE*)&ip;
    if(!ip)return 1;
    if(b[0]==10 || b[0]==127)return 1;
    if(b[0]==192 && b[1]==168)return 1;
    if(b[0]==172 && b[1]>=16 && b[1]<=31)return 1;
    if(b[0]==169 && b[1]==254)return 1;
    if(b[0]==100 && b[1]>=64 && b[1]<=127)return 1;
    return 0;
}
static int ipv4_is_public_candidate(DWORD ip){return ip && !ipv4_is_private_or_local(ip);}

/* ----- selector135 generic Internet directory foundation -----
   The backend is deliberately title-owned rather than a GFWL social clone.
   A tiny UDP directory receives LIVE host registrations and can answer session
   searches.  Endpoint translation remains virtual inside Shadowrun, while the
   Winsock edge can target a real Internet endpoint learned from the directory.
*/
#define SRD_MAGIC_REQ 0x31445253UL /* 'SRD1' */
#define SRD_MAGIC_RSP 0x32445253UL /* 'SRD2' */
#define SRD_VERSION 2UL
#define SRD_OP_REGISTER 1UL
#define SRD_OP_QUERY 2UL
#define SRD_OP_UNREGISTER 3UL
#define SRD_OP_PUNCH 4UL
#define SRD_PACKET_BYTES 224

/* selector170 rendezvous control packets travel on the real game socket so
   the NAT mapping they create is the exact mapping Shadowrun will later use. */
#define SRP_MAGIC 0x31505253UL /* 'SRP1' */
#define SRP_VERSION 1UL
#define SRP_OP_CMD 1UL
#define SRP_OP_PROBE 2UL
#define SRP_OP_ACK 3UL
#define SRP_OP_PRIME 4UL
#define SRP_PACKET_BYTES 32
#define SRD_RECORD_BYTES 192
#define SRD_MAX_MATCHES 16

typedef struct {
    DWORD flags,max_public,max_private,filled_public,filled_private,real_ip,owner_tag,ping_ms;
    WORD real_port_net;
    BYTE info[60];
    ULONGLONG nonce;
    char name[64]; /* PMN1 full private-match display title */
    char map_name[32];
    char map_size[16];
    char game_type[24];
    /* selector199.6: native dedicated locator metadata carried in the
       directory response's previously-unused 16-byte gap. */
    DWORD dedicated_browser_flags;
    BYTE dedicated_vector[12];
} SRD_MATCH;

static struct {
    int loaded,enabled;
    DWORD ip;
    WORD port_net;
    DWORD advertise_ip;
    WORD advertise_port_net;
    char name[32];
    char map_name[32];
    char map_size[16];
    char game_type[24];
} g_srd_cfg;
/* selector198.11: clean stable live private-match browser metadata. Shadowrun serializes
   the selected map/mode combination as a compact combo id in the 25-byte
   QoS listen payload. Keep only the decoded id here; the directory packet
   resolves it to display names when advertising a hosted online session. */
static DWORD g_srd_live_combo_valid;
static DWORD g_srd_live_combo_id;
static SRD_MATCH g_srd_matches[SRD_MAX_MATCHES];
static DWORD g_srd_match_count;
static volatile DWORD g_remote_dedicated_active;
/* Diagnostic totals only. Route-selection counts are not delivery claims. */
static volatile DWORD g_dj15_direct,g_dj15_relay,g_dj15_rx_direct,g_dj15_rx_relay;
static DWORD g_dj15_reuse_logged;
static void dj15_summary(void){char line[240],*p=line;
 if(!g_remote_dedicated_active)return;
 p=m109_cat(p,"CI15 DEDICATED_JOIN routeSelectionsDirect=");p=m109_hex(p,g_dj15_direct);
 p=m109_cat(p," routeSelectionsRelay=");p=m109_hex(p,g_dj15_relay);
 p=m109_cat(p," gameSocketRxDirect=");p=m109_hex(p,g_dj15_rx_direct);
 p=m109_cat(p," gameSocketRxRelay=");p=m109_hex(p,g_dj15_rx_relay);*p=0;m109_atomic_line(line);
}
static DWORD g_remote_dedicated_kid_valid;
static XNKID g_remote_dedicated_kid;
static SOCKET g_game_socket=INVALID_SOCKET;
static WORD g_game_port_net;
static DWORD rd32le(const BYTE *p);
static ULONGLONG rd64le(const BYTE *p);
static DWORD srd_query_directory(void);
static int srd_send_packet_on(SOCKET s,const BYTE *pkt,DWORD cb);
static void srd_live_metadata_update_from_qos(const BYTE *b,DWORD cb,DWORD flags);

/* selector145: deterministic same-machine diagnostic fallback.
   The real UDP directory remains primary.  A host on the same Windows session
   mirrors its exact SRD REGISTER packet into named shared memory, allowing a
   second local Shadowrun process to consume it only when UDP gets no reply. */
#define SRD_LOCAL_MAP_NAME "Local\\ShadowrunSRD145"
static HANDLE g_srd_local_map;
static BYTE *g_srd_local_view;
static int srd_local_map_ensure_host(void){
    if(g_srd_local_view)return 1;
    if(!pCreateFileMappingA||!pMapViewOfFile)init_kernel();
    if(!pCreateFileMappingA||!pMapViewOfFile)return 0;
    g_srd_local_map=pCreateFileMappingA((HANDLE)(ULONG_PTR)0xFFFFFFFFUL,0,0x04UL,0,SRD_PACKET_BYTES,SRD_LOCAL_MAP_NAME);
    if(!g_srd_local_map||(LONG)(ULONG_PTR)g_srd_local_map==-1){g_srd_local_map=0;return 0;}
    g_srd_local_view=(BYTE*)pMapViewOfFile(g_srd_local_map,0x000F001FUL,0,0,SRD_PACKET_BYTES);
    if(!g_srd_local_view){pCloseHandle(g_srd_local_map);g_srd_local_map=0;return 0;}
    return 1;
}
static void srd_local_publish(const BYTE *pkt){
    if(g_srd_cfg.ip!=physical_loopback_ip()||!pkt)return;
    if(!srd_local_map_ensure_host()){append_line("O145 LOCALMIRROR publish-failed");return;}
    memcpy(g_srd_local_view,pkt,SRD_PACKET_BYTES);
    append_line("O145 LOCALMIRROR published");
}
static void srd_local_clear(void){
    if(g_srd_local_view){mem_zero(g_srd_local_view,SRD_PACKET_BYTES);append_line("O145 LOCALMIRROR cleared");}
}
static int srd_local_read(BYTE *pkt){
    HANDLE h;BYTE *v;int ok=0;
    if(!pkt||g_srd_cfg.ip!=physical_loopback_ip())return 0;
    if(!pOpenFileMappingA||!pMapViewOfFile||!pUnmapViewOfFile)init_kernel();
    if(!pOpenFileMappingA||!pMapViewOfFile||!pUnmapViewOfFile)return 0;
    h=pOpenFileMappingA(0x0004UL,0,SRD_LOCAL_MAP_NAME);
    if(!h||(LONG)(ULONG_PTR)h==-1)return 0;
    v=(BYTE*)pMapViewOfFile(h,0x0004UL,0,0,SRD_PACKET_BYTES);
    if(v){
        if(rd32le(v+0)==SRD_MAGIC_REQ&&rd32le(v+4)==SRD_OP_REGISTER&&rd32le(v+8)==SRD_VERSION){memcpy(pkt,v,SRD_PACKET_BYTES);ok=1;}
        pUnmapViewOfFile(v);
    }
    pCloseHandle(h);
    return ok;
}

/* ----- selector137 dedicated-browser compatibility bridge -----
   XLocatorCreateServerEnumerator returns a normal Windows event handle, but we
   retain a small side-table keyed by that handle so XEnumerate can distinguish
   dedicated-browser enumerators from friends/achievement enumerators.

   The ABI below matches the 32-bit GFWL SDK layout.  In particular XUSER_DATA
   is 16 bytes on x86 (the value union is 8-byte aligned), XUSER_PROPERTY is
   24 bytes, and XLOCATOR_SEARCHRESULT is 0x60 bytes. */
typedef unsigned short WCHAR16;
typedef struct {
    BYTE type;
    union {
        LONG nData;
        long long i64Data;
        double dblData;
        struct { DWORD cbData; WCHAR16 *pwszData; } string;
        float fData;
        struct { DWORD cbData; BYTE *pbData; } binary;
        struct { DWORD lo,hi; } ftData;
    };
} XUSER_DATA_LITE;
typedef struct { DWORD dwPropertyId; XUSER_DATA_LITE value; } XUSER_PROPERTY_LITE;
typedef struct {
    ULONGLONG serverID;
    DWORD dwServerType;
    XNADDR serverAddress;
    XNKID xnkid;
    XNKEY xnkey;
    DWORD dwMaxPublicSlots;
    DWORD dwMaxPrivateSlots;
    DWORD dwFilledPublicSlots;
    DWORD dwFilledPrivateSlots;
    DWORD cProperties;
    XUSER_PROPERTY_LITE *pProperties;
} XLOCATOR_SEARCHRESULT_LITE;
typedef char _s136_check_userdata[(sizeof(XUSER_DATA_LITE)==16)?1:-1];
typedef char _s136_check_userprop[(sizeof(XUSER_PROPERTY_LITE)==24)?1:-1];
typedef char _s136_check_locator[(sizeof(XLOCATOR_SEARCHRESULT_LITE)==0x60)?1:-1];

#define SR_LOC_ENUM_MAX 8
#define SR_LOC_PROP_MAX 32
#define SR_LOC_STR_CHARS 64
typedef struct {
    DWORD active;
    HANDLE h;
    DWORD max_items;
    DWORD prop_count;
    DWORD prop_ids[SR_LOC_PROP_MAX];
    DWORD delivered;
} SR_LOC_ENUM_STATE;
static SR_LOC_ENUM_STATE g_loc_enum[SR_LOC_ENUM_MAX];
static DWORD g_loc_enum_replace;
static XUSER_PROPERTY_LITE g_loc_props[SRD_MAX_MATCHES][SR_LOC_PROP_MAX];
static WCHAR16 g_loc_strings[SRD_MAX_MATCHES][SR_LOC_PROP_MAX][SR_LOC_STR_CHARS];
static BYTE g_loc_binary[SRD_MAX_MATCHES][SR_LOC_PROP_MAX][16];

static SR_LOC_ENUM_STATE *loc_enum_find(HANDLE h){
    DWORD i; for(i=0;i<SR_LOC_ENUM_MAX;i++) if(g_loc_enum[i].active&&g_loc_enum[i].h==h) return &g_loc_enum[i]; return 0;
}
static SR_LOC_ENUM_STATE *loc_enum_register(HANDLE h,DWORD max_items,DWORD prop_count,const DWORD *prop_ids){
    DWORD i,slot=SR_LOC_ENUM_MAX;
    for(i=0;i<SR_LOC_ENUM_MAX;i++){ if(g_loc_enum[i].active&&g_loc_enum[i].h==h){slot=i;break;} if(!g_loc_enum[i].active&&slot==SR_LOC_ENUM_MAX)slot=i; }
    if(slot==SR_LOC_ENUM_MAX) slot=(g_loc_enum_replace++)%SR_LOC_ENUM_MAX;
    SR_LOC_ENUM_STATE *e=&g_loc_enum[slot]; mem_zero(e,sizeof(*e)); e->active=1;e->h=h;e->max_items=max_items?max_items:1;
    if(prop_count>SR_LOC_PROP_MAX)prop_count=SR_LOC_PROP_MAX;e->prop_count=prop_count;
    for(i=0;i<prop_count;i++)e->prop_ids[i]=prop_ids?prop_ids[i]:0;
    return e;
}
static DWORD loc_prop_type(DWORD id){ return (id>>28)&0xFUL; }
static DWORD ascii_to_wide(WCHAR16 *dst,DWORD cap,const char *src){
    DWORD i=0;if(!dst||!cap)return 0;if(src)while(i+1<cap&&src[i]){dst[i]=(WCHAR16)(BYTE)src[i];i++;}dst[i]=0;return i;
}
static BYTE *loc_align8(BYTE *p){ ULONG_PTR v=(ULONG_PTR)p; v=(v+7UL)&~7UL; return (BYTE*)v; }
static int loc_is_dedicated(const SRD_MATCH *m){ return m && (m->flags&0x80000000UL)!=0; }
static const char *loc_text_for_id(DWORD id,const SRD_MATCH *m){
    if(loc_is_dedicated(m)){
        /* Native dedicated XLocatorServerAdvertise properties: name + password/
           MOTD fields. Map/mode comes from QoS, not these text slots. */
        switch(id){
            case 0x40008225UL: return m->name[0]?m->name:"Shadowrun Dedicated Server";
            case 0x40008226UL: return "";
            case 0x40008228UL: case 0x40008229UL: case 0x4000822AUL:
            case 0x4000822BUL: case 0x4000822CUL: case 0x4000822DUL:
            case 0x4000822EUL: return "";
            default: return "";
        }
    }
    switch(id){
        case 0x40008225UL: return m->name[0]?m->name:"Shadowrun Match"; /* server description */
        case 0x40008226UL: return m->map_name[0]?m->map_name:"Unknown"; /* map name */
        case 0x40008227UL: return "\x01";          /* encoded browser vector: first=1, count=0 */
        case 0x40008228UL: return m->game_type[0]?m->game_type:"Online Match";
        case 0x40008229UL: return m->map_name[0]?m->map_name:"Unknown"; /* alternate map field */
        case 0x4000822AUL: return "";              /* map hash/reserved */
        case 0x4000822BUL: return ""; /* HOST47: remove old selector198 duplicate mode in retail MOTD4 */
        case 0x4000822CUL: return m->name[0]?m->name:"Host"; /* host/user display */
        case 0x4000822DUL: return ""; /* selector198.1: no Map Size column */
        case 0x4000822EUL: return ""; /* reserved/unknown browser text field */
        default: return "";
    }
}
static int loc_fill_property_inline(XUSER_PROPERTY_LITE *p,DWORD id,const SRD_MATCH *m,BYTE **cursor,BYTE *end){
    DWORD t=loc_prop_type(id); mem_zero(p,sizeof(*p));p->dwPropertyId=id;p->value.type=(BYTE)t;
    switch(t){
        case 0: p->value.nData=0; break;
        case 1:
            if(id==0x10008207UL && loc_is_dedicated(m))p->value.nData=(LONG)(m->dedicated_browser_flags?m->dedicated_browser_flags:0x0000001CUL);
            else p->value.nData=(id==0x10008208UL)?hd2_browser_compat():0;
            break;
        case 2: p->value.i64Data=(long long)rd64le(m->info); break;
        case 3: p->value.dblData=0.0; break;
        case 4: {
            BYTE *q=loc_align8(*cursor); WCHAR16 *w;
            if(loc_is_dedicated(m) && id==0x40008227UL){
                /* The stock dedicated server supplies a 6-WCHAR encoded vector.
                   Preserve the 12 raw bytes captured from XLocatorServerAdvertise. */
                DWORD need=12; if(q+need>end)return 0; memcpy(q,m->dedicated_vector,need);
                p->value.string.cbData=6; p->value.string.pwszData=(WCHAR16*)q; *cursor=q+need; break;
            }else{
                const char *text=loc_text_for_id(id,m); DWORD chars=0,need;
                while(text&&text[chars]&&chars<63)chars++; need=(chars+1UL)*2UL;
                if(q+need>end)return 0; w=(WCHAR16*)q; ascii_to_wide(w,chars+1UL,text);
                /* Native dedicated-server advertisements use WCHAR count here
                   (e.g. 25 for a 24-char server name), while the historical
                   private-match bridge is intentionally left unchanged. */
                p->value.string.cbData=loc_is_dedicated(m)?(chars+1UL):need;
                p->value.string.pwszData=w; *cursor=q+need; break;
            }
        }
        case 5: p->value.fData=0.0f; break;
        case 6: p->value.binary.cbData=0; p->value.binary.pbData=0; break;
        case 7: p->value.ftData.lo=0;p->value.ftData.hi=0;break;
        default: p->value.type=0xFF; break;
    }
    return 1;
}
static DWORD loc_fill_rows(SR_LOC_ENUM_STATE *e,void *buffer,DWORD bufferBytes){
    DWORD dirc,out=0,i,cap,rowReserve; XLOCATOR_SEARCHRESULT_LITE *rows=(XLOCATOR_SEARCHRESULT_LITE*)buffer; DWORD self=local_instance_tag(); BYTE *cursor,*end;
    if(!e||!buffer||bufferBytes<sizeof(XLOCATOR_SEARCHRESULT_LITE))return 0;
    cap=e->max_items?e->max_items:1; if(cap>200)cap=200; rowReserve=cap*(DWORD)sizeof(XLOCATOR_SEARCHRESULT_LITE);
    if(rowReserve>bufferBytes)return 0;
    cursor=(BYTE*)buffer+rowReserve; end=(BYTE*)buffer+bufferBytes;
    dirc=srd_query_directory(); if(cap>SRD_MAX_MATCHES)cap=SRD_MAX_MATCHES;
    for(i=0;i<dirc&&out<cap;i++){
        SRD_MATCH *m=&g_srd_matches[i]; XLOCATOR_SEARCHRESULT_LITE *r; XUSER_PROPERTY_LITE *props; BYTE *pcur; DWORD j;
        if(m->owner_tag==self)continue;
        pcur=loc_align8(cursor);
        if(pcur + e->prop_count*(DWORD)sizeof(XUSER_PROPERTY_LITE) > end)break;
        props=(XUSER_PROPERTY_LITE*)pcur; pcur += e->prop_count*(DWORD)sizeof(XUSER_PROPERTY_LITE);
        r=&rows[out];mem_zero(r,sizeof(*r));
        r->serverID=((ULONGLONG)m->owner_tag<<32)|rd32le(m->info+4);
        /* Shadowrun's stock Dedicated Server browser historically consumed dedicated-server rows.
           Present community peer matches as PUBLIC dedicated rows here; selection will later be
           redirected into our peer-session join path instead of relying on stock Locator semantics. */
        r->dwServerType=0; /* XLOCATOR_SERVERTYPE_PUBLIC */
        memcpy(&r->serverAddress,m->info+8,sizeof(XNADDR));
        memcpy(&r->xnkid,m->info+0,sizeof(XNKID));
        memcpy(&r->xnkey,m->info+44,sizeof(XNKEY));
        r->dwMaxPublicSlots=m->max_public;r->dwMaxPrivateSlots=m->max_private;
        r->dwFilledPublicSlots=m->filled_public;r->dwFilledPrivateSlots=m->filled_private;
        r->cProperties=e->prop_count;r->pProperties=props;
        for(j=0;j<e->prop_count;j++) if(!loc_fill_property_inline(&props[j],e->prop_ids[j],m,&pcur,end)){r->cProperties=j;break;}
        cursor=loc_align8(pcur);
        {char z[16];append_text("O137 ROW idx=");u32hex(z,out);append_text(z);append_text(" type=");u32hex(z,r->dwServerType);append_text(z);append_text(" owner=");u32hex(z,m->owner_tag);append_text(z);append_text(" props=");u32hex(z,r->cProperties);append_text(z);append_text(" pprops=");u32hex(z,(DWORD)(ULONG_PTR)r->pProperties);append_text(z);append_text(" auxused=");u32hex(z,(DWORD)(cursor-((BYTE*)buffer+rowReserve)));append_text(z);append_text(" name=");append_text(m->name);if(loc_is_dedicated(m)){append_text(" nativeFlags=");u32hex(z,m->dedicated_browser_flags);append_text(z);}append_text("\r\n");}
        out++;
    }
    e->delivered+=out;return out;
}

static DWORD rd32le(const BYTE *p){ return (DWORD)p[0]|((DWORD)p[1]<<8)|((DWORD)p[2]<<16)|((DWORD)p[3]<<24); }
static void wr32le(BYTE *p,DWORD v){p[0]=(BYTE)v;p[1]=(BYTE)(v>>8);p[2]=(BYTE)(v>>16);p[3]=(BYTE)(v>>24);}
static void wr64le(BYTE *p,ULONGLONG v){for(int i=0;i<8;i++)p[i]=(BYTE)(v>>(8*i));}
static ULONGLONG rd64le(const BYTE *p){ULONGLONG v=0;for(int i=0;i<8;i++)v|=((ULONGLONG)p[i])<<(8*i);return v;}
static WORD parse_dec_word(const char *s,WORD defv){unsigned v=0;int any=0;while(s&&*s>='0'&&*s<='9'){any=1;v=v*10u+(unsigned)(*s-'0');if(v>65535u)return defv;s++;}return any?(WORD)v:defv;}
static int str_is_zero(const char*s){return s&&s[0]=='0'&&s[1]==0;}
static void str_copy_n(char*d,const char*s,DWORD cap){DWORD i=0;if(!d||!cap)return;if(s)while(i+1<cap&&s[i]){d[i]=s[i];i++;}d[i]=0;}
static WORD host_to_net_word(WORD x){return (WORD)((x>>8)|(x<<8));}

#include "private_name1.inc"

static void srd_load_config(void){
    char ipbuf[64],portbuf[16],enbuf[8],namebuf[64],advipbuf[64],advportbuf[16],mapbuf[64],typebuf[64];
    P_inet_addr pinet;
    if(g_srd_cfg.loaded)return;
    g_srd_cfg.loaded=1; g_srd_cfg.enabled=1;
    str_copy_n(ipbuf,"192.0.2.10",sizeof(ipbuf)); str_copy_n(portbuf,"3075",sizeof(portbuf));
    str_copy_n(enbuf,"1",sizeof(enbuf)); str_copy_n(namebuf,"My Shadowrun Server",sizeof(namebuf)); str_copy_n(advipbuf,"0.0.0.0",sizeof(advipbuf)); str_copy_n(advportbuf,"0",sizeof(advportbuf)); str_copy_n(mapbuf,"Unknown",sizeof(mapbuf)); str_copy_n(typebuf,"Online Match",sizeof(typebuf));
    if(!pGetPrivateProfileStringA)init_kernel();
    if(pGetPrivateProfileStringA){
        pGetPrivateProfileStringA("ShadowrunOnline","DirectoryIP","192.0.2.10",ipbuf,sizeof(ipbuf),".\\shadowrun_online.ini");
        pGetPrivateProfileStringA("ShadowrunOnline","DirectoryPort","3075",portbuf,sizeof(portbuf),".\\shadowrun_online.ini");
        pGetPrivateProfileStringA("ShadowrunOnline","Enabled","1",enbuf,sizeof(enbuf),".\\shadowrun_online.ini");
        pGetPrivateProfileStringA("ShadowrunOnline","MatchName","My Shadowrun Server",namebuf,sizeof(namebuf),".\\shadowrun_online.ini");
        pGetPrivateProfileStringA("ShadowrunOnline","AdvertiseIP","0.0.0.0",advipbuf,sizeof(advipbuf),".\\shadowrun_online.ini");
        pGetPrivateProfileStringA("ShadowrunOnline","AdvertisePort","0",advportbuf,sizeof(advportbuf),".\\shadowrun_online.ini");
        pGetPrivateProfileStringA("ShadowrunOnline","MapName","Unknown",mapbuf,sizeof(mapbuf),".\\shadowrun_online.ini");
        pGetPrivateProfileStringA("ShadowrunOnline","GameType","Online Match",typebuf,sizeof(typebuf),".\\shadowrun_online.ini");
    }
    g_srd_cfg.enabled=!str_is_zero(enbuf);
    g_srd_cfg.port_net=host_to_net_word(parse_dec_word(portbuf,3075));
    pinet=(P_inet_addr)wsproc("inet_addr");
    g_srd_cfg.ip=pinet?pinet(ipbuf):physical_loopback_ip();
    if(g_srd_cfg.ip==0xFFFFFFFFUL)g_srd_cfg.ip=physical_loopback_ip();
    g_srd_cfg.advertise_ip=pinet?pinet(advipbuf):0;if(g_srd_cfg.advertise_ip==0xFFFFFFFFUL)g_srd_cfg.advertise_ip=0;
    {WORD ap=parse_dec_word(advportbuf,0);g_srd_cfg.advertise_port_net=ap?host_to_net_word(ap):0;}
    str_copy_n(g_srd_cfg.name,namebuf,sizeof(g_srd_cfg.name));
    str_copy_n(g_srd_cfg.map_name,mapbuf,sizeof(g_srd_cfg.map_name));
    g_srd_cfg.map_size[0]=0; /* selector198.1: reserved protocol bytes; no Map Size field exists */
    str_copy_n(g_srd_cfg.game_type,typebuf,sizeof(g_srd_cfg.game_type));
    {char z[16];append_text("O135 DIRCFG enabled=");u32hex(z,(DWORD)g_srd_cfg.enabled);append_text(z);append_text(" ip=");u32hex(z,g_srd_cfg.ip);append_text(z);append_text(" portnet=");u32hex(z,(DWORD)g_srd_cfg.port_net);append_text(z);append_text(" advip=");u32hex(z,g_srd_cfg.advertise_ip);append_text(z);append_text(" advport=");u32hex(z,(DWORD)g_srd_cfg.advertise_port_net);append_text(z);append_text(" name=");append_text(g_srd_cfg.name);append_text(" map=");append_text(g_srd_cfg.map_name);append_text(" type=");append_line(g_srd_cfg.game_type);}
}

static void srd_server_addr(SOCKADDR_IN *sa){mem_zero(sa,sizeof(*sa));srd_load_config();sa->sin_family=AF_INET;sa->sin_port=g_srd_cfg.port_net;sa->sin_addr.s_addr=g_srd_cfg.ip;}


/* selector199.14: when the directory/relay is behind the same public NAT as
   the game host, the server can observe the registration through a hairpin as
   the gateway/NAT endpoint rather than the actual LAN machine.  Publish the
   LAN source address chosen by Windows for reaching DirectoryIP so the relay
   can route external-client packets directly to this game socket on the LAN.
   This is metadata only; native Shadowrun XNADDR and selector197 gameplay
   identities remain unchanged. */
static DWORD g_srd_lan_hint_done=0;
static DWORD g_srd_lan_hint_ip=0;
static DWORD srd_local_route_ip(void){
    P_socket psock;P_connect pconn;P_getsockname pgetsock;P_closesocket pcl;
    SOCKET s;SOCKADDR_IN dst,local;INT len;DWORD ip=0;char z[16];
    if(g_srd_lan_hint_done)return g_srd_lan_hint_ip;
    g_srd_lan_hint_done=1;srd_load_config();
    psock=(P_socket)wsproc("socket");pconn=(P_connect)wsproc("connect");pgetsock=(P_getsockname)wsproc("getsockname");pcl=(P_closesocket)wsproc("closesocket");
    if(!psock||!pconn||!pgetsock||!pcl)return 0;
    s=psock(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(s==INVALID_SOCKET)return 0;
    srd_server_addr(&dst);mem_zero(&local,sizeof(local));len=sizeof(local);
    if(pconn(s,&dst,sizeof(dst))==0 && pgetsock(s,&local,&len)==0)ip=local.sin_addr.s_addr;
    pcl(s);
    if(ip && ip!=physical_loopback_ip())g_srd_lan_hint_ip=ip;
    append_text("O216 LAN_ROUTE_HINT ip=");u32hex(z,g_srd_lan_hint_ip);append_text(z);append_text(" portnet=");u32hex(z,(DWORD)g_game_port_net);append_line(z);
    return g_srd_lan_hint_ip;
}

/* Real endpoint map keyed by the virtual 127.77.x.y address Shadowrun sees. */
typedef struct {DWORD active,virt_ip,real_ip,route_ip;WORD virt_port,real_port,route_port;DWORD kid_valid;BYTE kid[8];} SR_PEER_MAP;
#define SR_PEER_MAP_MAX 32
static SR_PEER_MAP g_peer_map[SR_PEER_MAP_MAX];
#include "route_diag21.inc"
static int peer_kid_equal(const SR_PEER_MAP*m,const XNKID*id){
    DWORD i;if(!m||!m->kid_valid||!id)return 0;for(i=0;i<8;i++)if(m->kid[i]!=id->ab[i])return 0;return 1;
}
static int peer_map_is_relay_endpoint(DWORD ip,WORD port){
    srd_load_config();return g_srd_cfg.enabled&&ip==g_srd_cfg.ip&&port==g_srd_cfg.port_net;
}
static void peer_map_set_at(DWORD virt_ip,WORD virt_port,DWORD real_ip,WORD real_port,const char *file,DWORD line){
    DWORD i,freei=SR_PEER_MAP_MAX;int was_active=0;
    if(!virt_ip||!real_ip||real_ip==physical_loopback_ip())return;
    for(i=0;i<SR_PEER_MAP_MAX;i++){
        if(g_peer_map[i].active&&g_peer_map[i].virt_ip==virt_ip){freei=i;was_active=1;break;}
        if(!g_peer_map[i].active&&freei==SR_PEER_MAP_MAX)freei=i;
    }
    if(freei<SR_PEER_MAP_MAX){SR_PEER_MAP*m=&g_peer_map[freei];DWORD oldip=m->route_ip;WORD oldport=m->route_port;
        if(!was_active){DWORD k;mem_zero(m,sizeof(*m));m->kid_valid=0;for(k=0;k<8;k++)m->kid[k]=0;}
        m->active=1;m->virt_ip=virt_ip;m->virt_port=virt_port;
        /* selector191: identity endpoint and transport route are separate.  A
           direct->relay transition must never erase the endpoint/XNKID tuple
           that created this secure address.  Relay-learned SR76 peers may have
           no physical identity endpoint at all; their peer-id is authoritative. */
        if((!m->real_ip||!m->real_port) && !peer_map_is_relay_endpoint(real_ip,real_port)){
            m->real_ip=real_ip;m->real_port=real_port;
        }
        m->route_ip=real_ip;m->route_port=real_port;
        c21_route(m,oldip,oldport,file,line);
        if(!SR_QUIET_HOTTRACE){char z[16];append_text("O191 PEERMAP virt=");u32hex(z,virt_ip);append_text(z);append_text(":" );u32hex(z,(DWORD)virt_port);append_text(z);
         append_text(" ident=");u32hex(z,m->real_ip);append_text(z);append_text(":" );u32hex(z,(DWORD)m->real_port);append_text(z);
         append_text(" route=");u32hex(z,m->route_ip);append_text(z);append_text(":" );u32hex(z,(DWORD)m->route_port);append_line(z);}}
}
#define peer_map_set(v,p,i,r) peer_map_set_at(v,p,i,r,__FILE__,__LINE__)
static void peer_map_tag_kid(DWORD virt_ip,const XNKID*id){
    DWORD i;if(!id)return;for(i=0;i<SR_PEER_MAP_MAX;i++)if(g_peer_map[i].active&&g_peer_map[i].virt_ip==virt_ip){DWORD k;g_peer_map[i].kid_valid=1;for(k=0;k<8;k++)g_peer_map[i].kid[k]=id->ab[k];return;}
}
static SR_PEER_MAP* peer_map_by_virtual(DWORD ip){for(DWORD i=0;i<SR_PEER_MAP_MAX;i++)if(g_peer_map[i].active&&g_peer_map[i].virt_ip==ip)return &g_peer_map[i];return 0;}
static SR_PEER_MAP* peer_map_by_real(DWORD ip,WORD port){for(DWORD i=0;i<SR_PEER_MAP_MAX;i++)if(g_peer_map[i].active&&g_peer_map[i].real_ip==ip&&g_peer_map[i].real_port==port)return &g_peer_map[i];return 0;}
static SR_PEER_MAP* peer_map_by_route(DWORD ip,WORD port){
    DWORD i;
    SR_PEER_MAP *first=0;
    for(i=0;i<SR_PEER_MAP_MAX;i++){
        SR_PEER_MAP *m=&g_peer_map[i];
        if(!m->active||m->route_ip!=ip||m->route_port!=port)continue;
        if(!first)first=m;
        /* A dedicated slot can have multiple secure identities over time.
           Only prefer the selected room on its exact direct endpoint. SR76
           relay identities continue to come from the frame itself. */
        if(g_remote_dedicated_active&&g_remote_dedicated_kid_valid&&
           m->real_ip==ip&&m->real_port==port&&peer_kid_equal(m,&g_remote_dedicated_kid))
            return m;
    }
    return first;
}
static SR_PEER_MAP* peer_map_by_real_kid(DWORD ip,WORD port,const XNKID*id){
    DWORD i;if(!id)return peer_map_by_real(ip,port);for(i=0;i<SR_PEER_MAP_MAX;i++)if(g_peer_map[i].active&&g_peer_map[i].real_ip==ip&&g_peer_map[i].real_port==port&&peer_kid_equal(&g_peer_map[i],id))return &g_peer_map[i];return 0;
}
static DWORD peer_map_real_count(DWORD ip,WORD port){DWORD i,n=0;for(i=0;i<SR_PEER_MAP_MAX;i++)if(g_peer_map[i].active&&g_peer_map[i].real_ip==ip&&g_peer_map[i].real_port==port)n++;return n;}

/* selector166: the host may first learn a LAN client only from recvfrom().
   Arm a one-shot endpoint hint when that happens.  If Shadowrun immediately
   asks XNetXnAddrToInAddr for 127.0.0.1:<same port> (the client still
   advertises its local loopback XNADDR), consume the hint so the remote
   client does not collapse back onto the host's own 127.77.x.y identity. */
static DWORD g_inbound_hint_virt_ip=0;
static WORD  g_inbound_hint_port=0;
static DWORD g_inbound_hint_armed=0;

/* selector169: online WAN hosts may see a NAT-rewritten client source port.
   Track public/online host lifetime so only that path is allowed to consume
   a loopback XNADDR when its advertised game port differs from the observed
   Internet source port.  LAN/System Link exact-port behavior remains first. */
static DWORD g_online_host_active=0;

/* selector170: directory-assisted UDP rendezvous.  The directory sees the
   client's game-socket NAT endpoint, asks the host game socket to send a
   probe to it, and the client records the probe's real source endpoint.
   This lets the join use the NAT-created host mapping without a UDP 1000
   port forward or a manually configured AdvertiseIP. */
static DWORD g_online_host_kid_active=0;
static BYTE  g_online_host_kid[8];

/* selector172: discover the host game socket's true public NAT mapping with
   STUN when the match directory itself is hairpinned behind that same NAT.
   The observed mapping is injected only into directory registration packets;
   Shadowrun's native/local XNADDR remains untouched. */
static DWORD g_stun_public_active=0;
static DWORD g_stun_public_ip=0;
static WORD  g_stun_public_port_net=0;
static DWORD g_stun_pending=0;
static DWORD g_stun_seq=0;
static BYTE  g_stun_txid[12];
static BYTE  g_stun_last_register[SRD_PACKET_BYTES];
static DWORD g_stun_last_register_valid=0;

static DWORD g_punch_host_active=0;
static DWORD g_punch_host_real_ip=0;
static WORD  g_punch_host_real_port=0;
static BYTE  g_punch_host_kid[8];

/* selector173: when the directory intentionally advertises itself as a
   gameplay relay, keep the physical relay endpoint (normally UDP 3075)
   separate from Shadowrun's logical peer port (normally UDP 1000).  The
   selected relay session is also retained so an embedded loopback XNADDR
   for the same XNKID resolves back to the relay peer instead of 127.77. */
static DWORD g_relay_peer_active=0;
static DWORD g_relay_peer_virt_ip=0;
static DWORD g_relay_peer_real_ip=0;
static WORD  g_relay_peer_real_port=0;
static WORD  g_relay_peer_logical_port=0;
static BYTE  g_relay_peer_kid[8];

/* selector175: preserve the selected virtual/XNKID identity after automatic
   relay fallback.  Selector174 correctly rebound the first virtual peer to the
   relay, but later repeated XNetXnAddrToInAddr calls for the directory-listed
   direct endpoint recomputed a second virtual peer and reset fallback state.
   Keep the original virtual peer pinned to the relay for the selected XNKID. */

/* selector174: seamless direct-first, relay-second join policy.  The directory
   marks responses that have relay service available.  A client still tries the
   listed direct/STUN endpoint first; if Shadowrun emits a run of join sends
   without receiving anything from that peer, the exact same virtual peer is
   rebound to the directory/relay endpoint.  Session/XNKID identity therefore
   stays stable across fallback. */
#define SRD_RSPF_RELAY_AVAILABLE 0x00000001UL
#define AUTO_RELAY_SEND_THRESHOLD 12UL
static DWORD g_auto_relay_available=0;
static DWORD g_auto_relay_candidate=0;
static DWORD g_auto_relay_fallback=0;
static DWORD g_auto_relay_virt_ip=0;
static DWORD g_auto_relay_direct_ip=0;
static WORD  g_auto_relay_direct_port=0;
static WORD  g_auto_relay_logical_port=0;
static DWORD g_auto_relay_send_count=0;
static DWORD g_auto_relay_inbound_seen=0;
static DWORD g_auto_relay_seen_logged=0;
static BYTE  g_auto_relay_kid[8];
static DWORD g_dp1_port_logged;

/* HOST19 / 199.22.38: relay fallback is per join, not process-global.
   HOST17-era state survived XSessionDelete, so a second dedicated join in the
   same process could begin with candidate=1/fallback=1 and immediately reuse
   the old relay route. Restore the selected peer map to its direct endpoint
   when known, then clear only the direct/relay selection state. Keep the
   directory relay-capability flag so a rejoin can still fall back if direct
   fails again. */
static void auto_relay_session_reset(void){
    cn_lan_invalidate();
    DWORD i;
    if(g_auto_relay_candidate && g_auto_relay_virt_ip &&
       g_auto_relay_direct_ip && g_auto_relay_direct_port){
        SR_PEER_MAP *m=peer_map_by_virtual(g_auto_relay_virt_ip);
        if(m)peer_map_set(g_auto_relay_virt_ip,
                         g_auto_relay_logical_port?g_auto_relay_logical_port:g_auto_relay_direct_port,
                         g_auto_relay_direct_ip,g_auto_relay_direct_port);
    }
    g_dj15_reuse_logged=0;
    g_dp1_port_logged=0;
    g_auto_relay_candidate=0;g_auto_relay_fallback=0;g_auto_relay_virt_ip=0;
    g_auto_relay_direct_ip=0;g_auto_relay_direct_port=0;g_auto_relay_logical_port=0;
    g_auto_relay_send_count=0;g_auto_relay_inbound_seen=0;g_auto_relay_seen_logged=0;
    for(i=0;i<8;i++)g_auto_relay_kid[i]=0;
    g_relay_peer_active=0;g_relay_peer_virt_ip=0;g_relay_peer_real_ip=0;
    g_relay_peer_real_port=0;g_relay_peer_logical_port=0;
    for(i=0;i<8;i++)g_relay_peer_kid[i]=0;
}

/* selector167: System Link discovery arrives from the remote host's UDP 1010
   broadcast socket, while the XSESSION_INFO embedded in Shadowrun's advert
   still contains that host's local loopback game address (normally
   127.0.0.1:1000).  Remember the real advertiser IP on non-host clients so
   the later XNetXnAddrToInAddr call can bind the advertised game port to the
   real LAN host rather than collapsing back onto this PC's own 127.77 token. */
static DWORD g_sl_advert_real_ip=0;
static DWORD g_sl_advert_armed=0;
static DWORD g_systemlink_host_active=0;

/* selector168: a System Link client resolves the selected host XNADDR more
   than once.  Selector167 consumed the advert correlation on the first call,
   so the second identical XNetXnAddrToInAddr call fell back to the local
   127.77 port token and join packets were sent back to the client itself.
   Persist the selected remote session identity for the lifetime of the 0x20
   join session. */
static DWORD g_sl_join_active=0;
static DWORD g_sl_join_selected=0;
static DWORD g_sl_join_real_ip=0;
static WORD  g_sl_join_game_port=0;
static BYTE  g_sl_join_kid[8];

static int sl_kid_equal(const XNKID *id){
    DWORD i;
    if(!id||!g_sl_join_selected)return 0;
    for(i=0;i<8;i++)if(id->ab[i]!=g_sl_join_kid[i])return 0;
    return 1;
}
static void sl_join_clear(void){
    DWORD i;
    g_sl_join_active=0;g_sl_join_selected=0;g_sl_join_real_ip=0;g_sl_join_game_port=0;
    for(i=0;i<8;i++)g_sl_join_kid[i]=0;
}
static void sl_join_select(DWORD real_ip,WORD game_port,const XNKID *id){
    DWORD i;
    g_sl_join_selected=1;g_sl_join_real_ip=real_ip;g_sl_join_game_port=game_port;
    for(i=0;i<8;i++)g_sl_join_kid[i]=id?id->ab[i]:0;
}


/* selector165/166: real LAN peers cannot use the old port-only 127.77 token.
   On two different PCs both Shadowrun instances normally bind UDP 1000, so
   the old scheme made the remote host and the local client both appear as
   127.77.3.232:1000.  Shadowrun then treated the connection as the same
   synthetic endpoint and the secure/join handshake never advanced.

   Keep 127.77.x.y unchanged for same-PC loopback tests.  Real non-loopback
   endpoints get a stable token in a separate 127.78.x.y namespace, derived
   from real endpoint + XNKID and collision-probed against active mappings. */
static DWORD remote_virtual_ip_for_endpoint(DWORD real_ip,WORD real_port,const XNKID *id){
    SR_PEER_MAP *existing=peer_map_by_real_kid(real_ip,real_port,id);
    DWORD k0=0,k1=0,h; WORD token; DWORD probe;
    if(existing)return existing->virt_ip;
    if(id){
        k0=((DWORD)id->ab[0])|((DWORD)id->ab[1]<<8)|((DWORD)id->ab[2]<<16)|((DWORD)id->ab[3]<<24);
        k1=((DWORD)id->ab[4])|((DWORD)id->ab[5]<<8)|((DWORD)id->ab[6]<<16)|((DWORD)id->ab[7]<<24);
    }
    h=real_ip ^ ((DWORD)real_port<<16) ^ (DWORD)real_port ^ k0 ^ (k1<<7) ^ (k1>>9);
    h^=(h>>16); token=(WORD)h; if(!token)token=1;
    for(probe=0;probe<0xFFFFUL;probe++){
        WORD t=(WORD)(token+(WORD)probe); BYTE hi=(BYTE)(t>>8),lo=(BYTE)t;
        DWORD vip=((DWORD)lo<<24)|((DWORD)hi<<16)|((DWORD)78<<8)|127UL;
        SR_PEER_MAP *m=peer_map_by_virtual(vip);
        if(!m || (m->real_ip==real_ip && m->real_port==real_port && (!id || peer_kid_equal(m,id))))return vip;
    }
    return ((DWORD)1<<24)|((DWORD)78<<8)|127UL;
}

static WORD sr_bswap16(WORD v){return (WORD)((v>>8)|(v<<8));}
static int stun_txid_equal(const BYTE *p){DWORD i;for(i=0;i<12;i++)if(p[i]!=g_stun_txid[i])return 0;return 1;}
static void stun_patch_register(BYTE *pkt){
    if(!pkt||!g_stun_public_active||!g_stun_public_ip||!g_stun_public_port_net)return;
    *(DWORD*)(pkt+44)=g_stun_public_ip;
    *(DWORD*)(pkt+48)=g_stun_public_ip;
    *(WORD*)(pkt+52)=g_stun_public_port_net;
}
static int stun_send_binding(void){
    BYTE pkt[20]; SOCKADDR_IN sa; SR_HOSTENT *he; P_gethostbyname gh; P_sendto psend; DWORD ip=0; DWORD tag,seq; INT sent; char z[16];
    if(g_game_socket==INVALID_SOCKET||g_stun_pending||g_stun_public_active)return 0;
    gh=(P_gethostbyname)wsproc("gethostbyname"); psend=(P_sendto)wsproc("sendto"); if(!gh||!psend)return 0;
    he=gh("stun.cloudflare.com");
    if(!he||he->h_addrtype!=AF_INET||he->h_length!=4||!he->h_addr_list||!he->h_addr_list[0]){append_line("O172 STUN_RESOLVE failed");return 0;}
    memcpy(&ip,he->h_addr_list[0],4);
    mem_zero(pkt,sizeof(pkt)); pkt[0]=0x00;pkt[1]=0x01;pkt[2]=0;pkt[3]=0;pkt[4]=0x21;pkt[5]=0x12;pkt[6]=0xA4;pkt[7]=0x42;
    tag=local_instance_tag(); seq=++g_stun_seq;
    g_stun_txid[0]=(BYTE)tag;g_stun_txid[1]=(BYTE)(tag>>8);g_stun_txid[2]=(BYTE)(tag>>16);g_stun_txid[3]=(BYTE)(tag>>24);
    g_stun_txid[4]=(BYTE)seq;g_stun_txid[5]=(BYTE)(seq>>8);g_stun_txid[6]=(BYTE)(seq>>16);g_stun_txid[7]=(BYTE)(seq>>24);
    g_stun_txid[8]='S';g_stun_txid[9]='R';g_stun_txid[10]='1';g_stun_txid[11]='7';
    memcpy(pkt+8,g_stun_txid,12);
    mem_zero(&sa,sizeof(sa));sa.sin_family=AF_INET;sa.sin_addr.s_addr=ip;sa.sin_port=sr_bswap16((WORD)3478);
    sent=psend(g_game_socket,(const char*)pkt,sizeof(pkt),0,&sa,sizeof(sa));
    if(sent==(INT)sizeof(pkt))g_stun_pending=1;
    append_text("O172 STUN_SEND server_ip=");u32hex(z,ip);append_text(z);append_text(" sent=");u32hex(z,(DWORD)(sent==(INT)sizeof(pkt)));append_line(z);
    return sent==(INT)sizeof(pkt);
}
static int stun_handle_bytes(const BYTE *p,DWORD cb,const SOCKADDR_IN *from){
    DWORD end,pos;char z[16];
    if(!p||cb<20)return 0;
    if(p[0]!=0x01||p[1]!=0x01||p[4]!=0x21||p[5]!=0x12||p[6]!=0xA4||p[7]!=0x42||!stun_txid_equal(p+8))return 0;
    end=20+(((DWORD)p[2]<<8)|(DWORD)p[3]);if(end>cb)end=cb;
    for(pos=20;pos+4<=end;){
        WORD at=(WORD)(((WORD)p[pos]<<8)|p[pos+1]);WORD al=(WORD)(((WORD)p[pos+2]<<8)|p[pos+3]);DWORD n=pos+4;
        if(n+(DWORD)al>end)break;
        if((at==0x0020||at==0x0001)&&al>=8&&p[n+1]==0x01){
            WORD ph=(WORD)(((WORD)p[n+2]<<8)|p[n+3]);BYTE b0=p[n+4],b1=p[n+5],b2=p[n+6],b3=p[n+7];DWORD ip;
            if(at==0x0020){ph^=0x2112;b0^=0x21;b1^=0x12;b2^=0xA4;b3^=0x42;}
            ip=(DWORD)b0|((DWORD)b1<<8)|((DWORD)b2<<16)|((DWORD)b3<<24);
            g_stun_public_ip=ip;g_stun_public_port_net=sr_bswap16(ph);g_stun_public_active=(ip&&ph)?1:0;g_stun_pending=0;
            append_text("O172 STUN_MAPPED public_ip=");u32hex(z,g_stun_public_ip);append_text(z);append_text(" public_portnet=");u32hex(z,(DWORD)g_stun_public_port_net);append_line(z);
            if(g_stun_public_active&&g_stun_last_register_valid&&g_game_socket!=INVALID_SOCKET){
                int rr;stun_patch_register(g_stun_last_register);rr=srd_send_packet_on(g_game_socket,g_stun_last_register,SRD_PACKET_BYTES);
                append_text("O172 STUN_REGISTER sent=");u32hex(z,(DWORD)rr);append_line(z);
            }
            return 1;
        }
        pos=n+(((DWORD)al+3UL)&~3UL);
    }
    append_line("O172 STUN_RESPONSE no-mapped-address");g_stun_pending=0;return 1;
}

static int kid_bytes_equal(const BYTE *a,const BYTE *b){
    DWORD i;if(!a||!b)return 0;for(i=0;i<8;i++)if(a[i]!=b[i])return 0;return 1;
}
static int punch_kid_equal(const XNKID *id){
    if(!id||!g_punch_host_active)return 0;
    return kid_bytes_equal(id->ab,g_punch_host_kid);
}
static void copy_kid8(BYTE *dst,const BYTE *src){DWORD i;for(i=0;i<8;i++)dst[i]=src?src[i]:0;}
static int relay_kid_equal(const XNKID *id){
    if(!id||!g_relay_peer_active)return 0;
    return kid_bytes_equal(id->ab,g_relay_peer_kid);
}
static int srd_match_kid(const XNKID *id){
    DWORD i;if(!id)return 0;
    for(i=0;i<g_srd_match_count;i++)if(kid_bytes_equal(id->ab,g_srd_matches[i].info))return 1;
    return 0;
}
/* selector199.5: tri-state lookup for a directory-selected remote.
   1 = dedicated row, 0 = known non-dedicated row, -1 = not a directory row. */
static int srd_match_dedicated_state(const XNKID *id){
    DWORD i;if(!id)return -1;
    for(i=0;i<g_srd_match_count;i++)if(kid_bytes_equal(id->ab,g_srd_matches[i].info))
        return (g_srd_matches[i].flags&0x80000000UL)?1:0;
    return -1;
}
static int auto_relay_kid_equal(const XNKID *id){
    if(!id||!g_auto_relay_candidate)return 0;
    return kid_bytes_equal(id->ab,g_auto_relay_kid);
}
static void auto_relay_note_direct(DWORD ip,WORD port){
    if(g_auto_relay_candidate && !g_auto_relay_fallback &&
       ip==g_auto_relay_direct_ip && port==g_auto_relay_direct_port){
        g_auto_relay_inbound_seen=1;
        if(!g_auto_relay_seen_logged){char z[16];g_auto_relay_seen_logged=1;append_text("O174 DIRECT_PATH peer_ip=");u32hex(z,ip);append_text(z);append_text(" portnet=");u32hex(z,(DWORD)port);append_line(z);}
    }
}
static void srd_punch_update_match(const BYTE *sid,DWORD real_ip,WORD real_port){
    DWORD i;
    for(i=0;i<g_srd_match_count;i++){
        SRD_MATCH *m=&g_srd_matches[i];
        if(kid_bytes_equal(m->info,sid)){
            m->real_ip=real_ip;m->real_port_net=real_port;
            *(DWORD*)(m->info+8)=real_ip;*(DWORD*)(m->info+12)=real_ip;*(WORD*)(m->info+16)=real_port;
        }
    }
}
static int srd_send_raw_game(const BYTE *pkt,DWORD cb,DWORD ip,WORD port){
    SOCKADDR_IN sa;P_sendto psend=(P_sendto)wsproc("sendto");
    if(!pkt||!cb||g_game_socket==INVALID_SOCKET||!psend||!ip||!port)return 0;
    mem_zero(&sa,sizeof(sa));sa.sin_family=AF_INET;sa.sin_addr.s_addr=ip;sa.sin_port=port;
    return psend(g_game_socket,(const char*)pkt,(INT)cb,0,&sa,sizeof(sa))==(INT)cb;
}
static int srd_punch_handle_bytes(const BYTE *p,DWORD cb,const SOCKADDR_IN *from){
    DWORD op,peer_ip,peer_port_dw;WORD peer_port;const BYTE *sid;BYTE out[SRP_PACKET_BYTES];char z[16];int sent;
    if(stun_handle_bytes(p,cb,from))return 1;
    if(!p||cb<SRP_PACKET_BYTES||!from)return 0;
    if(rd32le(p+0)!=SRP_MAGIC||rd32le(p+4)!=SRP_VERSION)return 0;
    op=rd32le(p+8);peer_ip=rd32le(p+12);peer_port_dw=rd32le(p+16);peer_port=(WORD)peer_port_dw;sid=p+20;
    if(op==SRP_OP_CMD){
        append_text("O170 PUNCH_CMD peer_ip=");u32hex(z,peer_ip);append_text(z);append_text(" peer_portnet=");u32hex(z,(DWORD)peer_port);append_text(z);append_text(" host_active=");u32hex(z,g_online_host_active);append_line(z);
        if(g_online_host_active&&g_online_host_kid_active&&kid_bytes_equal(sid,g_online_host_kid)&&peer_ip&&peer_port){
            mem_zero(out,sizeof(out));wr32le(out+0,SRP_MAGIC);wr32le(out+4,SRP_VERSION);wr32le(out+8,SRP_OP_PROBE);wr32le(out+12,0);wr32le(out+16,(DWORD)g_game_port_net);memcpy(out+20,sid,8);wr32le(out+28,local_instance_tag());
            sent=srd_send_raw_game(out,sizeof(out),peer_ip,peer_port);
            append_text("O170 PUNCH_SEND real_ip=");u32hex(z,peer_ip);append_text(z);append_text(" real_portnet=");u32hex(z,(DWORD)peer_port);append_text(z);append_text(" sent=");u32hex(z,(DWORD)sent);append_line(z);
        }else append_line("O170 PUNCH_CMD ignored-session-mismatch");
        return 1;
    }
    if(op==SRP_OP_PROBE){
        if(g_auto_relay_candidate && kid_bytes_equal(sid,g_auto_relay_kid))auto_relay_note_direct(from->sin_addr.s_addr,from->sin_port);
        g_punch_host_active=1;g_punch_host_real_ip=from->sin_addr.s_addr;g_punch_host_real_port=from->sin_port;copy_kid8(g_punch_host_kid,sid);
        srd_punch_update_match(sid,g_punch_host_real_ip,g_punch_host_real_port);
        append_text("O170 PUNCH_PROBE host_ip=");u32hex(z,g_punch_host_real_ip);append_text(z);append_text(" host_portnet=");u32hex(z,(DWORD)g_punch_host_real_port);append_line(z);
        mem_zero(out,sizeof(out));wr32le(out+0,SRP_MAGIC);wr32le(out+4,SRP_VERSION);wr32le(out+8,SRP_OP_ACK);wr32le(out+12,0);wr32le(out+16,(DWORD)g_game_port_net);memcpy(out+20,sid,8);wr32le(out+28,local_instance_tag());
        sent=srd_send_raw_game(out,sizeof(out),g_punch_host_real_ip,g_punch_host_real_port);
        append_text("O170 PUNCH_ACK sent=");u32hex(z,(DWORD)sent);append_line(z);
        return 1;
    }
    if(op==SRP_OP_PRIME){
        append_text("O171 PRIME_RECV peer_ip=");u32hex(z,from->sin_addr.s_addr);append_text(z);append_text(" peer_portnet=");u32hex(z,(DWORD)from->sin_port);append_line(z);
        /* A PRIME is deliberately harmless.  Its outbound twin opens the
           requester's NAT/filter; consuming it here keeps the control packet
           out of Shadowrun's gameplay parser. */
        return 1;
    }
    if(op==SRP_OP_ACK){
        append_text("O170 PUNCH_ACK_RECV peer_ip=");u32hex(z,from->sin_addr.s_addr);append_text(z);append_text(" peer_portnet=");u32hex(z,(DWORD)from->sin_port);append_line(z);
        return 1;
    }
    return 0;
}
static int srd_send_punch_request(const SRD_MATCH *m){
    BYTE pkt[SRD_PACKET_BYTES];char z[16];int sent;
    if(!m||g_game_socket==INVALID_SOCKET)return 0;
    mem_zero(pkt,sizeof(pkt));wr32le(pkt+0,SRD_MAGIC_REQ);wr32le(pkt+4,SRD_OP_PUNCH);wr32le(pkt+8,SRD_VERSION);wr32le(pkt+12,local_instance_tag());memcpy(pkt+16,m->info,8);wr32le(pkt+24,(DWORD)g_game_port_net);
    sent=srd_send_packet_on(g_game_socket,pkt,sizeof(pkt));
    append_text("O170 PUNCH_REQ owner=");u32hex(z,m->owner_tag);append_text(z);append_text(" sent=");u32hex(z,(DWORD)sent);append_line(z);
    return sent;
}

static int srd_send_hairpin_prime(const SRD_MATCH *m,DWORD candidate_ip,WORD candidate_port){
    BYTE pkt[SRP_PACKET_BYTES];char z[16];int sent;
    if(!m||g_game_socket==INVALID_SOCKET||!candidate_ip||!candidate_port)return 0;
    mem_zero(pkt,sizeof(pkt));wr32le(pkt+0,SRP_MAGIC);wr32le(pkt+4,SRP_VERSION);wr32le(pkt+8,SRP_OP_PRIME);
    wr32le(pkt+12,0);wr32le(pkt+16,(DWORD)g_game_port_net);memcpy(pkt+20,m->info,8);wr32le(pkt+28,local_instance_tag());
    sent=srd_send_raw_game(pkt,sizeof(pkt),candidate_ip,candidate_port);
    append_text("O171 PRIME_SEND candidate_ip=");u32hex(z,candidate_ip);append_text(z);append_text(" candidate_portnet=");u32hex(z,(DWORD)candidate_port);append_text(z);append_text(" sent=");u32hex(z,(DWORD)sent);append_line(z);
    return sent;
}

static int srd_send_packet_on(SOCKET s,const BYTE *pkt,DWORD cb){
    SOCKADDR_IN sa; P_sendto psend=(P_sendto)wsproc("sendto");
    if(!g_srd_cfg.enabled||s==INVALID_SOCKET||!psend)return 0;
    srd_server_addr(&sa);
    return psend(s,(const char*)pkt,(INT)cb,0,&sa,sizeof(sa))==(INT)cb;
}

static DWORD srd_query_directory(void){
    BYTE req[SRD_PACKET_BYTES],rsp[16+SRD_MAX_MATCHES*SRD_RECORD_BYTES];
    SOCKADDR_IN sa,from,local; INT fromlen,locallen; DWORD timeout=750,attempt,query_t0=0,query_rtt=0; INT n=-1;
    P_socket psock;P_sendto psend;P_recvfrom precv;P_setsockopt pset;P_closesocket pcl;P_bind pbind;P_getsockname pgetsock;P_WSAGetLastError perr;
    g_srd_match_count=0;srd_load_config();if(!g_srd_cfg.enabled)return 0;
    psock=(P_socket)wsproc("socket");psend=(P_sendto)wsproc("sendto");precv=(P_recvfrom)wsproc("recvfrom");pset=(P_setsockopt)wsproc("setsockopt");pcl=(P_closesocket)wsproc("closesocket");pbind=(P_bind)wsproc("bind");pgetsock=(P_getsockname)wsproc("getsockname");perr=(P_WSAGetLastError)wsproc("WSAGetLastError");
    if(!psock||!psend||!precv||!pcl)return 0;
    SOCKET sock=psock(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
    if(sock==INVALID_SOCKET){char z[16];append_text("O164 DIRSOCK create-fail err=");u32hex(z,perr?(DWORD)perr():0);append_line(z);return 0;}
    if(pset){INT sr=pset(sock,SOL_SOCKET,SO_RCVTIMEO,(const char*)&timeout,sizeof(timeout));char z[16];append_text("O164 DIRSOCK rcvtimeout ret=");u32hex(z,(DWORD)sr);append_text(z);append_text(" err=");u32hex(z,(sr==SOCKET_ERROR&&perr)?(DWORD)perr():0);append_line(z);}
    if(pbind){SOCKADDR_IN any;INT br;mem_zero(&any,sizeof(any));any.sin_family=AF_INET;any.sin_port=0;any.sin_addr.s_addr=0;br=pbind(sock,&any,sizeof(any));{char z[16];append_text("O164 DIRSOCK bind-any ret=");u32hex(z,(DWORD)br);append_text(z);append_text(" err=");u32hex(z,(br==SOCKET_ERROR&&perr)?(DWORD)perr():0);append_line(z);}}
    mem_zero(req,sizeof(req));wr32le(req+0,SRD_MAGIC_REQ);wr32le(req+4,SRD_OP_QUERY);wr32le(req+8,SRD_VERSION);wr32le(req+12,local_instance_tag());
    srd_server_addr(&sa);
    {char z[16];append_text("O164 DIRTARGET ip=");u32hex(z,sa.sin_addr.s_addr);append_text(z);append_text(" portnet=");u32hex(z,(DWORD)sa.sin_port);append_text(z);append_text(" reqtag=");u32hex(z,rd32le(req+12));append_line(z);}
    for(attempt=0;attempt<3;attempt++){
        INT sent,senderr=0,recverr=0;
        fromlen=sizeof(from);mem_zero(&from,sizeof(from));mem_zero(rsp,sizeof(rsp));
        if(!pGetTickCount)init_kernel(); query_t0=pGetTickCount?pGetTickCount():0;
        sent=psend(sock,(const char*)req,sizeof(req),0,&sa,sizeof(sa));
        if(sent==SOCKET_ERROR&&perr)senderr=perr();
        locallen=sizeof(local);mem_zero(&local,sizeof(local));
        if(pgetsock&&pgetsock(sock,&local,&locallen)==0){char z[16];append_text("O164 DIRSEND attempt=");u32hex(z,attempt+1);append_text(z);append_text(" ret=");u32hex(z,(DWORD)sent);append_text(z);append_text(" err=");u32hex(z,(DWORD)senderr);append_text(z);append_text(" local_ip=");u32hex(z,local.sin_addr.s_addr);append_text(z);append_text(" local_portnet=");u32hex(z,(DWORD)local.sin_port);append_line(z);}else{char z[16];append_text("O164 DIRSEND attempt=");u32hex(z,attempt+1);append_text(z);append_text(" ret=");u32hex(z,(DWORD)sent);append_text(z);append_text(" err=");u32hex(z,(DWORD)senderr);append_line(z);}
        n=precv(sock,(char*)rsp,sizeof(rsp),0,&from,&fromlen);
        if(n==SOCKET_ERROR&&perr)recverr=perr();
        {char z[16];append_text("O164 DIRRECV attempt=");u32hex(z,attempt+1);append_text(z);append_text(" ret=");u32hex(z,(DWORD)n);append_text(z);append_text(" err=");u32hex(z,(DWORD)recverr);append_text(z);append_text(" from_ip=");u32hex(z,from.sin_addr.s_addr);append_text(z);append_text(" from_portnet=");u32hex(z,(DWORD)from.sin_port);if(n>=16){append_text(z);append_text(" magic=");u32hex(z,rd32le(rsp+0));append_text(z);append_text(" ver=");u32hex(z,rd32le(rsp+4));append_text(z);append_text(" count=");u32hex(z,rd32le(rsp+8));}append_line(z);}
        if(n>=16&&rd32le(rsp)==SRD_MAGIC_RSP&&rd32le(rsp+4)==SRD_VERSION){DWORD t1=pGetTickCount?pGetTickCount():0;query_rtt=(query_t0&&t1>=query_t0)?(t1-query_t0):0;break;}
    }
    pcl(sock);
    if(n<16||rd32le(rsp)!=SRD_MAGIC_RSP||rd32le(rsp+4)!=SRD_VERSION){
        append_line("O164 DIRQUERY no-valid-response; direct-UDP-only mode returns zero matches");
        return 0;
    }
    {char z[16];append_text("O164 DIRQUERY udp-success_attempt=");u32hex(z,attempt+1);append_line(z);}
    g_auto_relay_available=(rd32le(rsp+12)&SRD_RSPF_RELAY_AVAILABLE)?1:0;
    {char z[16];append_text("O174 DIRCAP relay_available=");u32hex(z,g_auto_relay_available);append_line(z);}
    DWORD count=rd32le(rsp+8);if(count>SRD_MAX_MATCHES)count=SRD_MAX_MATCHES;if((DWORD)n<16+count*SRD_RECORD_BYTES)count=((DWORD)n-16)/SRD_RECORD_BYTES;
    for(DWORD i=0;i<count;i++){
        BYTE*r=rsp+16+i*SRD_RECORD_BYTES;SRD_MATCH*m=&g_srd_matches[i];mem_zero(m,sizeof(*m));
        m->flags=rd32le(r+0);m->max_public=rd32le(r+4);m->max_private=rd32le(r+8);m->real_ip=rd32le(r+12);m->real_port_net=(WORD)rd32le(r+16);
        memcpy(m->info,r+20,60);m->nonce=rd64le(r+80);m->owner_tag=rd32le(r+88);memcpy(m->name,r+92,20);m->name[20]=0;pmn1_decode(m,r);
        m->filled_public=rd32le(r+112);m->filled_private=rd32le(r+116);
        memcpy(m->map_name,r+120,32);m->map_name[31]=0;m->map_size[0]=0;
        m->dedicated_browser_flags=rd32le(r+152);memcpy(m->dedicated_vector,r+156,12);
        memcpy(m->game_type,r+168,24);m->game_type[23]=0;m->ping_ms=query_rtt;
        *(DWORD*)(m->info+8)=m->real_ip; *(DWORD*)(m->info+12)=m->real_ip; *(WORD*)(m->info+16)=m->real_port_net;
        {char z[16];append_text("O164 DIRREC idx=");u32hex(z,i);append_text(z);append_text(" owner=");u32hex(z,m->owner_tag);append_text(z);append_text(" real_ip=");u32hex(z,m->real_ip);append_text(z);append_text(" real_portnet=");u32hex(z,(DWORD)m->real_port_net);append_text(z);append_text(" flags=");u32hex(z,m->flags);append_text(z);append_text(" ping=");u32hex(z,m->ping_ms);append_text(z);append_text(" filled=");u32hex(z,m->filled_public);append_text(z);append_text(" map=");append_text(m->map_name);append_text(" type=");append_line(m->game_type);}
    }
    g_srd_match_count=count;
    if(g_game_socket!=INVALID_SOCKET){
        for(DWORD i=0;i<count;i++){
            SRD_MATCH *m=&g_srd_matches[i];
            DWORD listed_ip=m->real_ip; WORD listed_port=m->real_port_net;
            srd_send_punch_request(m);
            /* When the directory is hairpinned through the same router as the
               host, it can list a private gateway endpoint (observed here as
               192.0.2.40:1000).  The Internet-facing address is then the
               configured DirectoryIP.  Prime that public candidate from the
               real game socket and use it for the tentative join.  A received
               selector170 PROBE still supersedes this with the exact observed
               host endpoint. */
            if(ipv4_is_private_or_local(listed_ip) && ipv4_is_public_candidate(g_srd_cfg.ip) && listed_port){
                char z[16];
                m->real_ip=g_srd_cfg.ip;
                *(DWORD*)(m->info+8)=m->real_ip;*(DWORD*)(m->info+12)=m->real_ip;*(WORD*)(m->info+16)=listed_port;
                append_text("O171 HAIRPIN_CANDIDATE listed_ip=");u32hex(z,listed_ip);append_text(z);append_text(" -> public_ip=");u32hex(z,m->real_ip);append_text(z);append_text(" portnet=");u32hex(z,(DWORD)listed_port);append_line(z);
                srd_send_hairpin_prime(m,m->real_ip,listed_port);
            }else if(ipv4_is_public_candidate(listed_ip) && listed_port){
                char z[16];
                append_text("O172 PRIME_PUBLIC host_ip=");u32hex(z,listed_ip);append_text(z);append_text(" host_portnet=");u32hex(z,(DWORD)listed_port);append_line(z);
                srd_send_hairpin_prime(m,listed_ip,listed_port);
            }
        }
    }
    {char z[16];append_text("O164 DIRQUERY count=");u32hex(z,count);append_line(z);}return count;
}


static void translate_outbound_sockaddr(const void *vp,INT len,SOCKADDR_IN *tmp,const void **outp){
    *outp=vp;
    if(vp && len>=(INT)sizeof(SOCKADDR_IN)){
        const SOCKADDR_IN *sa=(const SOCKADDR_IN*)vp;
        if(sa->sin_family==AF_INET && is_virtual_peer_ip(sa->sin_addr.s_addr)){
            SR_PEER_MAP *m=peer_map_by_virtual(sa->sin_addr.s_addr);
            *tmp=*sa;
            if(m){
                if(g_auto_relay_available && g_auto_relay_candidate && !g_auto_relay_fallback &&
                   !g_auto_relay_inbound_seen && sa->sin_addr.s_addr==g_auto_relay_virt_ip){
                    g_auto_relay_send_count++;
                    if(g_auto_relay_send_count>=AUTO_RELAY_SEND_THRESHOLD &&
                       g_srd_cfg.enabled && g_srd_cfg.ip && g_srd_cfg.port_net){
                        char z[16];
                        g_auto_relay_fallback=1;
                        peer_map_set(g_auto_relay_virt_ip,g_auto_relay_logical_port,g_srd_cfg.ip,g_srd_cfg.port_net);
                        g_relay_peer_active=1;g_relay_peer_virt_ip=g_auto_relay_virt_ip;
                        g_relay_peer_real_ip=g_srd_cfg.ip;g_relay_peer_real_port=g_srd_cfg.port_net;
                        g_relay_peer_logical_port=g_auto_relay_logical_port;copy_kid8(g_relay_peer_kid,g_auto_relay_kid);
                        append_text("O174 RELAY_FALLBACK sends=");u32hex(z,g_auto_relay_send_count);append_text(z);
                        append_text(" direct_ip=");u32hex(z,g_auto_relay_direct_ip);append_text(z);append_text(" direct_portnet=");u32hex(z,(DWORD)g_auto_relay_direct_port);append_text(z);
                        append_text(" relay_ip=");u32hex(z,g_srd_cfg.ip);append_text(z);append_text(" relay_portnet=");u32hex(z,(DWORD)g_srd_cfg.port_net);append_line(z);
                        m=peer_map_by_virtual(sa->sin_addr.s_addr);
                    }
                }
                tmp->sin_addr.s_addr=m->route_ip; tmp->sin_port=m->route_port;
                cn_lan_out(sa->sin_addr.s_addr,tmp);
                if(g_remote_dedicated_active&&sa->sin_addr.s_addr==g_auto_relay_virt_ip){
                 if(tmp->sin_addr.s_addr==g_srd_cfg.ip&&tmp->sin_port==g_srd_cfg.port_net)__sync_fetch_and_add(&g_dj15_relay,1);
                 else __sync_fetch_and_add(&g_dj15_direct,1);
                }
            } else tmp->sin_addr.s_addr=physical_loopback_ip();
            *outp=tmp;
        }
    }
}

static void dj15_receive(const void*from,const INT*len){
 const SOCKADDR_IN*a=(const SOCKADDR_IN*)from;
 if(!g_remote_dedicated_active||!a||!len||*len<(INT)sizeof(*a)||a->sin_family!=AF_INET)return;
 if(a->sin_addr.s_addr==g_srd_cfg.ip&&a->sin_port==g_srd_cfg.port_net)__sync_fetch_and_add(&g_dj15_rx_relay,1);
 else if(a->sin_addr.s_addr==g_auto_relay_direct_ip&&a->sin_port==g_auto_relay_direct_port)__sync_fetch_and_add(&g_dj15_rx_direct,1);
}
/* DP1: directory ports select real UDP sockets, while the native dedicated
 * conduit sends to virtual port 1000. Normalize only the selected dedicated
 * host's returned address. Keep all route/admission/mesh metadata intact:
 * authentication checks the physical endpoint BEFORE this translation.
 * Relay DATA already supplies its native source port and bypasses this map.
 */
static WORD dp1_native_port(DWORD vip,WORD port){
    SR_PEER_MAP*m;
    if(!g_remote_dedicated_active||!g_remote_dedicated_kid_valid||
       !g_auto_relay_candidate||!vip||vip!=g_auto_relay_virt_ip||
       !g_auto_relay_direct_port||port!=g_auto_relay_direct_port||
       port==host_to_net_word(1000)||
       (g_auto_relay_direct_ip==g_srd_cfg.ip&&port==g_srd_cfg.port_net)||
       !kid_bytes_equal(g_remote_dedicated_kid.ab,g_auto_relay_kid))return port;
    m=peer_map_by_virtual(vip);
    if(!m||!peer_kid_equal(m,&g_remote_dedicated_kid))return port;
    if(!g_dp1_port_logged){
        char line[128],*p=line;g_dp1_port_logged=1;
        p=m109_cat(p,"DP1 DEDICATED_NATIVE_PORT external_portnet=");p=m109_hex(p,port);
        p=m109_cat(p," native_portnet=");p=m109_hex(p,host_to_net_word(1000));*p=0;m109_atomic_line(line);
    }
    return host_to_net_word(1000);
}
static void translate_inbound_sockaddr(void *vp,INT len){
    if(vp && len>=(INT)sizeof(SOCKADDR_IN)){
        SOCKADDR_IN *sa=(SOCKADDR_IN*)vp;
        auto_relay_note_direct(sa->sin_addr.s_addr,sa->sin_port);
        if(g_auto_relay_fallback && g_auto_relay_candidate &&
           sa->sin_addr.s_addr==g_auto_relay_direct_ip && sa->sin_port==g_auto_relay_direct_port){
            sa->sin_addr.s_addr=g_auto_relay_virt_ip;sa->sin_port=dp1_native_port(g_auto_relay_virt_ip,g_auto_relay_logical_port);return;
        }
        SR_PEER_MAP *m=peer_map_by_route(sa->sin_addr.s_addr,sa->sin_port);
        if(m){ sa->sin_addr.s_addr=m->virt_ip; sa->sin_port=dp1_native_port(m->virt_ip,m->virt_port); return; }

        /* selector166: on a real two-PC LAN the host has no directory-derived
           peer map for the joining client.  Learn the remote endpoint from the
           first inbound datagram, expose a unique 127.78 token to Shadowrun,
           and arm a one-shot XNADDR fallback for the client's loopback-advertised
           address.  Existing mapped peers (the browser/client side) never enter
           this branch, so selector165 behavior there is unchanged. */
        if(sa->sin_family==AF_INET &&
           sa->sin_addr.s_addr!=0 &&
           sa->sin_addr.s_addr!=0xFFFFFFFFUL &&
           sa->sin_addr.s_addr!=physical_loopback_ip() &&
           !is_virtual_peer_ip(sa->sin_addr.s_addr)){
            DWORD real_ip=sa->sin_addr.s_addr;
            WORD real_port=sa->sin_port;
            if(real_port==(WORD)0xF203 && !g_systemlink_host_active){
                g_sl_advert_real_ip=real_ip;
                g_sl_advert_armed=1;
                {char z[16];append_text("O167 SL_ADVERT real_ip=");u32hex(z,real_ip);append_line(z);}
            }
            DWORD vip=remote_virtual_ip_for_endpoint(real_ip,real_port,0);
            peer_map_set(vip,real_port,real_ip,real_port);
            g_inbound_hint_virt_ip=vip;
            g_inbound_hint_port=real_port;
            g_inbound_hint_armed=1;
            {char z[16];append_text("O166 INBOUND_PEER real_ip=");u32hex(z,real_ip);append_text(z);append_text(" portnet=");u32hex(z,(DWORD)real_port);append_text(z);append_text(" virt_ip=");u32hex(z,vip);append_line(z);}
            sa->sin_addr.s_addr=vip;
            sa->sin_port=real_port;
            return;
        }

        if(sa->sin_family==AF_INET &&
           sa->sin_addr.s_addr==physical_loopback_ip() &&
           sa->sin_port!=(WORD)0xF203){
            sa->sin_addr.s_addr=virtual_ip_for_port_net(sa->sin_port);
        }
    }
}

/* CJ2: lifetime diagnostic counters only. Occupied/unprocessed slots are
 * NOT proof of pending Windows I/O. These never control networking behavior.
 * c0 recv slot overwritten by other handle; c1 recv same-handle reuse;
 * c2 same-handle reuse with processed=0 (not necessarily pending);
 * c3 relay OV table full replacement; c4 cancellation API calls;
 * c5/c6/c7 overlapped recv returns immediate/pending/other failure;
 * c8/c9/c10 overlapped send returns immediate/pending/other failure;
 * c11 tracked completion successes; c12 untracked completion successes
 * (normal for direct sends); c13 completion failures excluding INCOMPLETE;
 * c14/c15 approximate current recv/relay occupied slots, not pending depth. */
#define CJ2_IO_COUNTERS 14
#define CJ2_IO_FIELDS 16
static volatile DWORD g_cj2_io[CJ2_IO_COUNTERS];
static P_WSAGetLastError g_cj2_wsa_error;
static void cj2_io_add(DWORD index){__sync_fetch_and_add(&g_cj2_io[index],1);}
static void cj2_io_prepare(void){if(!g_cj2_wsa_error)g_cj2_wsa_error=(P_WSAGetLastError)wsproc("WSAGetLastError");}
/* Resolve BEFORE the network call, then read its error before other work. */
static DWORD cj2_io_error(void){return g_cj2_wsa_error?(DWORD)g_cj2_wsa_error():0xffffffffUL;}
#include "selector177_mesh.inc"

typedef struct {
    void *ov;
    void *from;
    INT *fromlen;
    void *bufs;
    DWORD cnt;
    DWORD original_capacity;
    DWORD processed;
    DWORD logical_bytes;
    DWORD netbuf[2]; /* WSABUF {len,buf} for our oversized receive scratch */
    BYTE scratch[SR176_MAX_PACKET];
} VRECV_TRACK;

#define VRECV_TRACK_MAX 32
static VRECV_TRACK g_vrecv_track[VRECV_TRACK_MAX];
static DWORD g_vrecv_track_next=0;
static BYTE g_sr177_recv_sync[SR176_MAX_PACKET];

static VRECV_TRACK* vtrack_recv(void *ov,void *from,INT *fromlen,void *bufs,DWORD cnt){
    DWORD i;
    VRECV_TRACK*t;
    if(!ov)return 0;
    for(i=0;i<VRECV_TRACK_MAX;i++)if(g_vrecv_track[i].ov==ov){t=&g_vrecv_track[i];cj2_io_add(1);if(!t->processed)cj2_io_add(2);goto fill;}
    i=g_vrecv_track_next++ % VRECV_TRACK_MAX;t=&g_vrecv_track[i];
    if(t->ov)cj2_io_add(0);
fill:
    mem_zero(t,sizeof(*t));
    t->ov=ov;t->from=from;t->fromlen=fromlen;t->bufs=bufs;t->cnt=cnt;
    t->original_capacity=sr176_wsabuf_total(bufs,cnt);
    t->netbuf[0]=SR176_MAX_PACKET;t->netbuf[1]=(DWORD)(ULONG_PTR)t->scratch;
    return t;
}

static VRECV_TRACK* vfind_recv(void *ov){
    if(!ov)return 0;
    for(DWORD i=0;i<VRECV_TRACK_MAX;i++){
        if(g_vrecv_track[i].ov==ov)return &g_vrecv_track[i];
    }
    return 0;
}
static void vclear_recv(VRECV_TRACK*t){if(t)mem_zero(t,sizeof(*t));}
/* v[0..13] are cumulative; v[14..15] are approximate occupied-slot counts.
 * No lock is taken and no networking structure is modified by this snapshot. */
static void cj2_io_snapshot(DWORD *v){
 DWORD i;for(i=0;i<CJ2_IO_COUNTERS;i++)v[i]=__sync_fetch_and_add(&g_cj2_io[i],0);
 v[14]=v[15]=0;for(i=0;i<VRECV_TRACK_MAX;i++)if(g_vrecv_track[i].ov)v[14]++;
 for(i=0;i<SR176_OV_MAX;i++)if(g_sr176_ov[i].used)v[15]++;
}
static void m66_cap(DWORD api,INT rr,DWORD bytes,void*ov,void*bufs,DWORD cnt,const void*from,INT fromlen,DWORD err);
/* Retail consumes immediate overlapped receives without polling their result.
 * Normalize the sender and process control traffic once, before either path
 * returns the completed datagram to the game. */
static void sr177_finish_sender(VRECV_TRACK *t, DWORD length){
    if(!t->from || !t->fromlen || *t->fromlen<(INT)sizeof(SOCKADDR_IN))return;
    if(!length)return;
    /* Use the contiguous, already unwrapped bytes even when the caller uses several buffers. */
    if(srd_punch_handle_bytes(t->scratch,length,(const SOCKADDR_IN *)t->from))return;
    m66_cap(2,0,length,t->ov,t->netbuf,1,t->from,*t->fromlen,0);
    translate_inbound_sockaddr(t->from,*t->fromlen);
}

static DWORD sr177_finish_recv(VRECV_TRACK*t,DWORD wire_bytes){
    DWORD logical,cap;
    if(!t)return wire_bytes;
    if(t->processed)return t->logical_bytes;
    if(!wire_bytes){t->processed=1;t->logical_bytes=0;return 0;}
    logical=sr176_post_linear((char*)t->scratch,wire_bytes,t->from,t->fromlen);
    cap=t->original_capacity;
    if(cap==0xFFFFFFFFUL)cap=0;
    if(logical>cap){__atomic_fetch_add(&g_nd1_truncated,1,__ATOMIC_RELAXED);logical=cap;}
    if(logical)sr176_wsabuf_copy_in(t->bufs,t->cnt,t->scratch,logical);
    sr177_finish_sender(t,logical);
    t->processed=1;t->logical_bytes=logical;
    return logical;
}

EXPORT INT STDCALL XWSAStartup(WORD v, void *d){trace_line("XWSAStartup"); RESOLVE(P_WSAStartup,f,"WSAStartup"); return f(v,d); }
EXPORT INT STDCALL XWSACleanup(void){trace_line("XWSACleanup"); RESOLVE(P_WSACleanup,f,"WSACleanup"); return f(); }
EXPORT SOCKET STDCALL XSocketCreate(INT af,INT type,INT protocol){trace_line("XSocketCreate"); RESOLVE(P_socket,f,"socket"); if(protocol==0xFE)protocol=IPPROTO_UDP; return f(af,type,protocol); }
EXPORT INT STDCALL XSocketClose(SOCKET s){trace_line("XSocketClose"); RESOLVE(P_closesocket,f,"closesocket"); return f(s); }
EXPORT INT STDCALL XSocketIOCTLSocket(SOCKET s,LONG cmd,DWORD *arg){trace_line("XSocketIOCTLSocket"); RESOLVE(P_ioctlsocket,f,"ioctlsocket"); return f(s,cmd,arg); }
EXPORT INT STDCALL XSocketSetSockOpt(SOCKET s,INT level,INT opt,const char* val,INT len){trace_line("XSocketSetSockOpt"); RESOLVE(P_setsockopt,f,"setsockopt"); return f(s,level,opt,val,len); }
EXPORT INT STDCALL XSocketGetSockName(SOCKET s,void* name,INT *len){trace_line("XSocketGetSockName"); RESOLVE(P_getsockname,f,"getsockname"); return f(s,name,len); }
EXPORT INT STDCALL XSocketBind(SOCKET s,const void* a,INT len){
    log_sockaddr("XSocketBind",a,len);
    RESOLVE(P_bind,f,"bind");
    {
        INT r=f(s,a,len);
        {
            DWORD req_port=0; INT err=0; char n[16];
            if(a && len>=(INT)sizeof(SOCKADDR_IN)){
                const SOCKADDR_IN *qa=(const SOCKADDR_IN*)a;
                if(qa->sin_family==AF_INET) req_port=(DWORD)((qa->sin_port>>8)|(qa->sin_port<<8));
            }
            if(r!=0){ P_WSAGetLastError ge=(P_WSAGetLastError)wsproc("WSAGetLastError"); err=ge?ge():10093; }
            append_text("O182 BIND_RESULT port=");u32hex(n,req_port);append_text(n);
            append_text(" result=");u32hex(n,(DWORD)r);append_text(n);
            append_text(" err=");u32hex(n,(DWORD)err);append_line(n);
        }
        if(r==0 && a && len>=(INT)sizeof(SOCKADDR_IN)){
            const SOCKADDR_IN *sa=(const SOCKADDR_IN*)a;
            if(sa->sin_family==AF_INET && sa->sin_port){
                g_local_bound_port_net=sa->sin_port;
                {
                    WORD hp=(WORD)((sa->sin_port>>8)|(sa->sin_port<<8));
                    char pb[8]; u16dec(pb,hp);
                    append_text("BOUND_PORT "); append_line(pb);
                    if(hp>=1000 && hp!=1010){ g_game_socket=s; g_game_port_net=sa->sin_port; append_text("O135 GAME_SOCKET port=");append_line(pb); sr176_hello_all(); }
                }
            }
        }
        return r;
    }
}
EXPORT INT STDCALL XSocketConnect(SOCKET s,const void* a,INT len){trace_line("XSocketConnect"); RESOLVE(P_connect,f,"connect"); return f(s,a,len); }

EXPORT INT STDCALL XSocketRecvFrom(SOCKET s,char* b,INT l,INT fl,void* from,INT* fromlen){
    trace_line("XSocketRecvFrom");
    RESOLVE(P_recvfrom,f,"recvfrom");
    {
        INT r=f(s,(char*)g_sr177_recv_sync,(INT)SR176_MAX_PACKET,fl,from,fromlen);
        if(r>0 && from && fromlen){
            DWORD logical=sr176_post_linear((char*)g_sr177_recv_sync,(DWORD)r,from,fromlen);
            if(logical>(DWORD)((l>0)?l:0))__atomic_fetch_add(&g_nd1_truncated,1,__ATOMIC_RELAXED);
            DWORD copy=(logical>(DWORD)((l>0)?l:0))?(DWORD)((l>0)?l:0):logical;
            if(copy&&b)memcpy(b,g_sr177_recv_sync,(UINT)copy);r=(INT)copy;
            if(r>0 && srd_punch_handle_bytes((const BYTE*)b,(DWORD)r,(const SOCKADDR_IN*)from))return r;
            if(r>0){ DWORD wb[2]; wb[0]=(DWORD)r; wb[1]=(DWORD)(ULONG_PTR)b; m66_cap(3,r,(DWORD)r,0,wb,1,from,*fromlen,0); translate_inbound_sockaddr(from,*fromlen); }
        }
        else if(r>=0 && from && fromlen)translate_inbound_sockaddr(from,*fromlen);
        return r;
    }
}
EXPORT INT STDCALL XSocketSendTo(SOCKET s,const char* b,INT l,INT fl,const void* to,INT tolen){
    SOCKADDR_IN tmp;
    const void *realto=to;
    SR176_PEER *mp;DWORD nd_tick=pGetTickCount?pGetTickCount():0;
    if(g_send_log_count<12){log_sockaddr("XSocketSendTo",to,tolen);g_send_log_count++;}
    translate_outbound_sockaddr(to,tolen,&tmp,&realto);
    mp=sr176_relay_target(to,tolen,realto,tolen);
    RESOLVE(P_sendto,f,"sendto");
    {INT result=(mp&&l>=0&&(DWORD)l<=SR176_MAX_PACKET-SR176_HEADER_BYTES)?sr176_send_linear(f,s,b,l,fl,realto,tolen,mp):f(s,b,l,fl,realto,tolen);
     if(to&&tolen>=(INT)sizeof(SOCKADDR_IN))nd1_event(nd_tick,((const SOCKADDR_IN*)to)->sin_addr.s_addr,sr176_is_relay_addr(realto,tolen)?2:1,l>0?(DWORD)l:0,1,result<0,0,0);
     return result;}

}
typedef struct { DWORD pid,api,ret,bytes,err,ov,raw_ip,virt_ip; WORD raw_port,virt_port; DWORD b0,b4; } M66_ROW;
#define M66_MAX 96
static M66_ROW g_m66[M66_MAX]; static DWORD g_m66_n=0;
static volatile DWORD g_m101_last_bytes=0,g_m101_last_b0=0,g_m101_last_b4=0;
static volatile DWORD g_m101_last_raw_ip=0,g_m101_last_virt_ip=0;
static volatile DWORD g_m101_last_raw_port=0,g_m101_last_virt_port=0;
static volatile DWORD g_m103_last_d0=0,g_m103_last_d1=0,g_m103_last_d2=0,g_m103_last_d3=0;
static volatile DWORD g_m103_last_d4=0,g_m103_last_d5=0,g_m103_last_d6=0,g_m103_last_d7=0;
static volatile DWORD g_m104_last_d8=0,g_m104_last_d9=0,g_m104_last_d10=0,g_m104_last_d11=0;
static volatile DWORD g_m104_last_d12=0,g_m104_last_d13=0,g_m104_last_d14=0,g_m104_last_d15=0;
static DWORD m66_u32(const BYTE*p){ return p?((DWORD)p[0]|((DWORD)p[1]<<8)|((DWORD)p[2]<<16)|((DWORD)p[3]<<24)):0; }
static void m66_cap(DWORD api,INT rr,DWORD bytes,void*ov,void*bufs,DWORD cnt,const void*from,INT fromlen,DWORD err){
    M66_ROW*r; SOCKADDR_IN raw,virt; DWORD b0=0,b4=0; raw.sin_family=0; raw.sin_port=0; raw.sin_addr.s_addr=0; virt=raw;
    if(g_m66_n>=M66_MAX || !bytes)return;
    if(from && fromlen>=(INT)sizeof(SOCKADDR_IN)){raw=*(const SOCKADDR_IN*)from;virt=raw;translate_inbound_sockaddr(&virt,sizeof(virt));}
    if(bufs && cnt){DWORD*w=(DWORD*)bufs;if(w[1]){BYTE*bp=(BYTE*)(ULONG_PTR)w[1];b0=m66_u32(bp);if(bytes>=8)b4=m66_u32(bp+4);
        g_m103_last_d0=(bytes>=4)?m66_u32(bp+0):0; g_m103_last_d1=(bytes>=8)?m66_u32(bp+4):0;
        g_m103_last_d2=(bytes>=12)?m66_u32(bp+8):0; g_m103_last_d3=(bytes>=16)?m66_u32(bp+12):0;
        g_m103_last_d4=(bytes>=20)?m66_u32(bp+16):0; g_m103_last_d5=(bytes>=24)?m66_u32(bp+20):0;
        g_m103_last_d6=(bytes>=28)?m66_u32(bp+24):0; g_m103_last_d7=(bytes>=32)?m66_u32(bp+28):0;
        g_m104_last_d8=(bytes>=36)?m66_u32(bp+32):0; g_m104_last_d9=(bytes>=40)?m66_u32(bp+36):0;
        g_m104_last_d10=(bytes>=44)?m66_u32(bp+40):0; g_m104_last_d11=(bytes>=48)?m66_u32(bp+44):0;
        g_m104_last_d12=(bytes>=52)?m66_u32(bp+48):0; g_m104_last_d13=(bytes>=56)?m66_u32(bp+52):0;
        g_m104_last_d14=(bytes>=60)?m66_u32(bp+56):0; g_m104_last_d15=(bytes>=64)?m66_u32(bp+60):0;}}
    r=&g_m66[g_m66_n++];r->pid=pGetCurrentProcessId?pGetCurrentProcessId():0;r->api=api;r->ret=(DWORD)rr;r->bytes=bytes;r->err=err;r->ov=(DWORD)(ULONG_PTR)ov;r->raw_ip=raw.sin_addr.s_addr;r->raw_port=raw.sin_port;r->virt_ip=virt.sin_addr.s_addr;r->virt_port=virt.sin_port;r->b0=b0;r->b4=b4;g_m101_last_bytes=bytes;g_m101_last_b0=b0;g_m101_last_b4=b4;g_m101_last_raw_ip=raw.sin_addr.s_addr;g_m101_last_raw_port=raw.sin_port;g_m101_last_virt_ip=virt.sin_addr.s_addr;g_m101_last_virt_port=virt.sin_port;
    if(!SR_QUIET_HOTTRACE){ char n[16]; append_text("M67LIVE pid=");u32hex(n,r->pid);append_text(n);append_text(" api=");u32hex(n,r->api);append_text(n);append_text(" bytes=");u32hex(n,r->bytes);append_text(n);append_text(" raw_ip=");u32hex(n,r->raw_ip);append_text(n);append_text(" raw_port=");u32hex(n,r->raw_port);append_text(n);append_text(" virt_ip=");u32hex(n,r->virt_ip);append_text(n);append_text(" virt_port=");u32hex(n,r->virt_port);append_text(n);append_text(" b0=");u32hex(n,r->b0);append_text(n);append_text(" b4=");u32hex(n,r->b4);append_line(n); }
    if(!SR_QUIET_HOTTRACE){ char n[16]; append_text("M103RECV bytes=");u32hex(n,bytes);append_text(n);
      append_text(" d0=");u32hex(n,g_m103_last_d0);append_text(n); append_text(" d1=");u32hex(n,g_m103_last_d1);append_text(n);
      append_text(" d2=");u32hex(n,g_m103_last_d2);append_text(n); append_text(" d3=");u32hex(n,g_m103_last_d3);append_text(n);
      append_text(" d4=");u32hex(n,g_m103_last_d4);append_text(n); append_text(" d5=");u32hex(n,g_m103_last_d5);append_text(n);
      append_text(" d6=");u32hex(n,g_m103_last_d6);append_text(n); append_text(" d7=");u32hex(n,g_m103_last_d7);append_line(n); }
}
static void m66_dump(void){DWORD i;char n[16];append_line("=== INBOUND_RECV_066_BEGIN ===");append_text("M66 HITS=");u32hex(n,g_m66_n);append_line(n);for(i=0;i<g_m66_n;i++){M66_ROW*r=&g_m66[i];append_text("M66 pid=");u32hex(n,r->pid);append_text(n);append_text(" api=");u32hex(n,r->api);append_text(n);append_text(" ret=");u32hex(n,r->ret);append_text(n);append_text(" bytes=");u32hex(n,r->bytes);append_text(n);append_text(" err=");u32hex(n,r->err);append_text(n);append_text(" ov=");u32hex(n,r->ov);append_text(n);append_text(" raw_ip=");u32hex(n,r->raw_ip);append_text(n);append_text(" raw_port=");u32hex(n,r->raw_port);append_text(n);append_text(" virt_ip=");u32hex(n,r->virt_ip);append_text(n);append_text(" virt_port=");u32hex(n,r->virt_port);append_text(n);append_text(" b0=");u32hex(n,r->b0);append_text(n);append_text(" b4=");u32hex(n,r->b4);append_line(n);}append_line("=== INBOUND_RECV_066_END ===");}

EXPORT INT STDCALL XWSARecvFrom(SOCKET s,void* bufs,DWORD cnt,DWORD* recvd,DWORD* flags,void* from,INT* fromlen,void* ov,void* cb){
    trace_line("XWSARecvFrom");
    RESOLVE(P_WSARecvFrom,f,"WSARecvFrom");
    {
        INT r;
        if(ov && !cb){
            VRECV_TRACK*t=vtrack_recv(ov,from,fromlen,bufs,cnt);DWORD cjerr=0;
            SR176_OV*c=sr176_ov_get(ov,1);c->kind=2;cj2_io_prepare();
            r=f(s,t->netbuf,1,recvd,flags,from,fromlen,ov,cb);
            if(r!=0)cjerr=cj2_io_error();cj2_io_add(r==0?5:cjerr==997?6:7);
            if(r==0 && recvd)*recvd=sr177_finish_recv(t,*recvd);
        } else if(!ov){
            DWORD one[2];one[0]=SR176_MAX_PACKET;one[1]=(DWORD)(ULONG_PTR)g_sr177_recv_sync;
            r=f(s,one,1,recvd,flags,from,fromlen,ov,cb);
            if(r==0 && from && fromlen){
                int ctrl=0;DWORD wire=recvd?*recvd:0,got=wire,cap=sr176_wsabuf_total(bufs,cnt);
                if(got)got=sr176_post_linear((char*)g_sr177_recv_sync,got,from,fromlen);
                if(cap==0xFFFFFFFFUL)cap=0;if(got>cap){__atomic_fetch_add(&g_nd1_truncated,1,__ATOMIC_RELAXED);got=cap;}
                if(got)sr176_wsabuf_copy_in(bufs,cnt,g_sr177_recv_sync,got);if(recvd)*recvd=got;
                if(got&&bufs&&cnt){DWORD*w=(DWORD*)bufs;if(w[1]&&w[0]>=got)ctrl=srd_punch_handle_bytes((const BYTE*)(ULONG_PTR)w[1],got,(const SOCKADDR_IN*)from);}
                if(!ctrl&&got){m66_cap(1,r,got,0,bufs,cnt,from,*fromlen,0);translate_inbound_sockaddr(from,*fromlen);}
            }
        } else {
            /* Retail uses event completions. Never expose unfiltered datagrams
               to an unsupported callback receiver on a HOST1 player host. */
            if(g_host_installed&&host_is_owner()){
                typedef void (STDCALL *HOST_WSAERROR)(INT);
                HOST_WSAERROR seterr=(HOST_WSAERROR)wsproc("WSASetLastError");
                if(recvd)*recvd=0;if(seterr)seterr(10045);return -1;
            }
            r=f(s,bufs,cnt,recvd,flags,from,fromlen,ov,cb);
        }
        return r;
    }
}


/* 0.91: wire-level scan for the joining ROLE=1 conduit nonce.
   M90 already proves the failing conduit reaches 66D1F0.  Capture its local
   nonce at that point, then scan the actual WSABUFs handed to XWSASendTo.
   This does not alter packet bytes or socket behavior. */
typedef struct { DWORD pid,callno,len,cnt,seg,off,mode,n1,n2,b0,b4,d0,d1,d2,d3,orig_ip; WORD orig_port; } M91_ROW;
#define M91_MAX 64
static M91_ROW g_m91[M91_MAX]; static DWORD g_m91_n=0,g_m91_send_calls=0,g_m91_pair_hits=0,g_m91_n1_hits=0,g_m91_n2_hits=0;
static DWORD g_m91_nonce1=0,g_m91_nonce2=0,g_m91_nonce_obj=0;
static DWORD m91_rd32(const BYTE*p){return ((DWORD)p[0])|((DWORD)p[1]<<8)|((DWORD)p[2]<<16)|((DWORD)p[3]<<24);}
static DWORD m91_bswap(DWORD x){return (x>>24)|((x>>8)&0x0000FF00)|((x<<8)&0x00FF0000)|(x<<24);}
static void m91_scan_wsabufs(void*bufs,DWORD cnt,const void*to,INT tolen){
    DWORD i,j,total=0,callno=++g_m91_send_calls; DWORD n1=g_m91_nonce1,n2=g_m91_nonce2;
    if(!bufs||!cnt||!n1||!n2)return;
    for(i=0;i<cnt;i++){DWORD*w=(DWORD*)bufs; total+=w[i*2];}
    for(i=0;i<cnt;i++){
        DWORD*w=(DWORD*)bufs; DWORD len=w[i*2]; BYTE*p=(BYTE*)(ULONG_PTR)w[i*2+1];
        if(!p||len<4)continue;
        for(j=0;j+4<=len;j++){
            DWORD v=m91_rd32(p+j); DWORD mode=0;
            if(v==n1){g_m91_n1_hits++; mode=1;} else if(v==n2){g_m91_n2_hits++; mode=2;}
            else if(v==m91_bswap(n1))mode=4; else if(v==m91_bswap(n2))mode=8;
            if(j+8<=len){DWORD v2=m91_rd32(p+j+4); if(v==n1&&v2==n2){g_m91_pair_hits++;mode=3;} if(v==m91_bswap(n1)&&v2==m91_bswap(n2))mode=12;}
            if(mode && g_m91_n<M91_MAX){M91_ROW*r=&g_m91[g_m91_n++];const SOCKADDR_IN*o=(const SOCKADDR_IN*)to;
                mem_zero(r,sizeof(*r));r->pid=local_instance_tag();r->callno=callno;r->len=total;r->cnt=cnt;r->seg=i;r->off=j;r->mode=mode;r->n1=n1;r->n2=n2;
                if(len>=4)r->b0=m91_rd32(p);if(len>=8)r->b4=m91_rd32(p+4);if(len>=4)r->d0=m91_rd32(p);if(len>=8)r->d1=m91_rd32(p+4);if(len>=12)r->d2=m91_rd32(p+8);if(len>=16)r->d3=m91_rd32(p+12);
                if(to&&tolen>=16){r->orig_ip=o->sin_addr.s_addr;r->orig_port=o->sin_port;}
                if(!SR_QUIET_HOTTRACE){char n[16];append_text("M91WIRE pid=");u32hex(n,r->pid);append_text(n);append_text(" call=");u32hex(n,r->callno);append_text(n);append_text(" len=");u32hex(n,r->len);append_text(n);append_text(" seg=");u32hex(n,r->seg);append_text(n);append_text(" off=");u32hex(n,r->off);append_text(n);append_text(" mode=");u32hex(n,r->mode);append_text(n);append_text(" N1=");u32hex(n,r->n1);append_text(n);append_text(" N2=");u32hex(n,r->n2);append_text(n);append_text(" b0=");u32hex(n,r->b0);append_text(n);append_text(" b4=");u32hex(n,r->b4);append_text(n);append_text(" d2=");u32hex(n,r->d2);append_text(n);append_text(" d3=");u32hex(n,r->d3);append_text(n);append_text(" dst_ip=");u32hex(n,r->orig_ip);append_text(n);append_text(" dst_port=");u32hex(n,r->orig_port);append_line(n);}
            }
        }
    }
}
static void m91_dump(void){DWORD i;char n[16];append_line("=== ROLE1_WIRE_SCAN_091_BEGIN ===");append_text("M91 SEND_CALLS=");u32hex(n,g_m91_send_calls);append_text(n);append_text(" ROWS=");u32hex(n,g_m91_n);append_text(n);append_text(" PAIR_HITS=");u32hex(n,g_m91_pair_hits);append_text(n);append_text(" N1_HITS=");u32hex(n,g_m91_n1_hits);append_text(n);append_text(" N2_HITS=");u32hex(n,g_m91_n2_hits);append_text(n);append_text(" OBJ=");u32hex(n,g_m91_nonce_obj);append_text(n);append_text(" N1=");u32hex(n,g_m91_nonce1);append_text(n);append_text(" N2=");u32hex(n,g_m91_nonce2);append_line(n);for(i=0;i<g_m91_n;i++){M91_ROW*r=&g_m91[i];append_text("M91 pid=");u32hex(n,r->pid);append_text(n);append_text(" call=");u32hex(n,r->callno);append_text(n);append_text(" len=");u32hex(n,r->len);append_text(n);append_text(" off=");u32hex(n,r->off);append_text(n);append_text(" mode=");u32hex(n,r->mode);append_text(n);append_text(" b0=");u32hex(n,r->b0);append_text(n);append_text(" b4=");u32hex(n,r->b4);append_text(n);append_text(" d2=");u32hex(n,r->d2);append_text(n);append_text(" d3=");u32hex(n,r->d3);append_line(n);}append_line("=== ROLE1_WIRE_SCAN_091_END ===");}

typedef struct { DWORD pid,caller,cnt,len0,ret,sentv,err,ov,orig_ip,real_ip; WORD orig_port,real_port; DWORD b0,b4; } M65_ROW;
#define M65_MAX 64
static M65_ROW g_m65[M65_MAX]; static DWORD g_m65_n=0;
static DWORD m65_u32(const BYTE*p){ return p?((DWORD)p[0]|((DWORD)p[1]<<8)|((DWORD)p[2]<<16)|((DWORD)p[3]<<24)):0; }
static void m65_dump(void){DWORD i;char n[16];append_line("=== STATE7_WSA_SEND_065_BEGIN ===");append_text("M65 HITS=");u32hex(n,g_m65_n);append_line(n);for(i=0;i<g_m65_n;i++){M65_ROW*r=&g_m65[i];append_text("M65 pid=");u32hex(n,r->pid);append_text(n);append_text(" caller=");u32hex(n,r->caller);append_text(n);append_text(" cnt=");u32hex(n,r->cnt);append_text(n);append_text(" len0=");u32hex(n,r->len0);append_text(n);append_text(" ret=");u32hex(n,r->ret);append_text(n);append_text(" sent=");u32hex(n,r->sentv);append_text(n);append_text(" err=");u32hex(n,r->err);append_text(n);append_text(" ov=");u32hex(n,r->ov);append_text(n);append_text(" orig_ip=");u32hex(n,r->orig_ip);append_text(n);append_text(" orig_port=");u32hex(n,r->orig_port);append_text(n);append_text(" real_ip=");u32hex(n,r->real_ip);append_text(n);append_text(" real_port=");u32hex(n,r->real_port);append_text(n);append_text(" b0=");u32hex(n,r->b0);append_text(n);append_text(" b4=");u32hex(n,r->b4);append_line(n);}append_line("=== STATE7_WSA_SEND_065_END ===");}
EXPORT INT STDCALL XWSASendTo(SOCKET s,void* bufs,DWORD cnt,DWORD* sent,DWORD flags,const void* to,INT tolen,void* ov,void* cb){
    SOCKADDR_IN tmp;
    const void *realto=to;
    DWORD caller=(DWORD)(ULONG_PTR)__builtin_return_address(0);
    BYTE *exe=(BYTE*)find_module("Shadowrun.exe");
    BOOL tag=0; /* HOST19 clean candidate: temporary SYNC5 wire tracer disabled */
    DWORD len0=0,b0=0,b4=0,sent_before=sent?*sent:0;
    SR176_PEER *mp=0;DWORD nd_tick=pGetTickCount?pGetTickCount():0,nd_bytes=sr176_wsabuf_total(bufs,cnt);
    if(nd_bytes==0xffffffffUL)nd_bytes=0;
    if(bufs && cnt){ DWORD *w=(DWORD*)bufs; len0=w[0]; if(w[1]){BYTE*bp=(BYTE*)(ULONG_PTR)w[1]; b0=m65_u32(bp); b4=(len0>=8)?m65_u32(bp+4):0;} }
    m91_scan_wsabufs(bufs,cnt,to,tolen);
    if(g_wsa_send_log_count<12){log_sockaddr("XWSASendTo",to,tolen);g_wsa_send_log_count++;}
    translate_outbound_sockaddr(to,tolen,&tmp,&realto);
    mp=sr176_relay_target(to,tolen,realto,tolen);
    RESOLVE(P_WSASendTo,f,"WSASendTo");
    { INT rr;DWORD cjerr=0;if(ov)cj2_io_prepare();
      rr=(mp && sr176_wsabuf_total(bufs,cnt)<=SR176_MAX_PACKET-SR176_HEADER_BYTES)?sr176_send_wsa(f,s,bufs,cnt,sent,flags,realto,tolen,ov,cb,mp):f(s,bufs,cnt,sent,flags,realto,tolen,ov,cb);
      if(ov){if(rr!=0)cjerr=cj2_io_error();cj2_io_add(rr==0?8:cjerr==997?9:10);}
      if(to&&tolen>=(INT)sizeof(SOCKADDR_IN))nd1_event(nd_tick,((const SOCKADDR_IN*)to)->sin_addr.s_addr,sr176_is_relay_addr(realto,tolen)?2:1,nd_bytes,1,rr!=0,ov!=0,0);
      if(tag && g_m65_n<M65_MAX){ M65_ROW*r=&g_m65[g_m65_n++]; const SOCKADDR_IN*o=(const SOCKADDR_IN*)to; const SOCKADDR_IN*q=(const SOCKADDR_IN*)realto; P_WSAGetLastError ge=(P_WSAGetLastError)wsproc("WSAGetLastError");
        r->pid=pGetCurrentProcessId?pGetCurrentProcessId():0;r->caller=caller;r->cnt=cnt;r->len0=len0;r->ret=(DWORD)rr;r->sentv=sent?*sent:sent_before;r->err=(rr==-1&&ge)?(DWORD)ge():0;r->ov=(DWORD)(ULONG_PTR)ov;r->orig_ip=(to&&tolen>=16)?o->sin_addr.s_addr:0;r->orig_port=(to&&tolen>=16)?o->sin_port:0;r->real_ip=(realto&&tolen>=16)?q->sin_addr.s_addr:0;r->real_port=(realto&&tolen>=16)?q->sin_port:0;r->b0=b0;r->b4=b4;
        { char z[16]; append_text("SYNC5 WIRE t_ms=");u32hex(z,pGetTickCount?pGetTickCount():0);append_text(z);append_text(" n=");u32hex(z,g_m65_n);append_text(z);append_text(" len=");u32hex(z,len0);append_text(z);append_text(" ret=");u32hex(z,(DWORD)rr);append_text(z);append_text(" sent=");u32hex(z,r->sentv);append_text(z);append_text(" err=");u32hex(z,r->err);append_text(z);append_text(" orig_ip=");u32hex(z,r->orig_ip);append_text(z);append_text(" orig_port=");u32hex(z,(DWORD)r->orig_port);append_text(z);append_text(" real_ip=");u32hex(z,r->real_ip);append_text(z);append_text(" real_port=");u32hex(z,(DWORD)r->real_port);append_text(z);append_text(" b0=");u32hex(z,b0);append_text(z);append_text(" b4=");u32hex(z,b4);append_line(z); } }
      return rr; }
}
EXPORT BOOL STDCALL XWSAGetOverlappedResult(SOCKET s,void* ov,DWORD* bytes,BOOL wait,DWORD* flags){
    trace_line("XWSAGetOverlappedResult");
    RESOLVE(P_WSAGetOverlappedResult,f,"WSAGetOverlappedResult");
    {
        BOOL r;DWORD cjerr=0;cj2_io_prepare();r=f(s,ov,bytes,wait,flags);
        if(!r){cjerr=cj2_io_error();if(cjerr!=996)cj2_io_add(13);}
        if(r){
            SR176_OV *mc=sr176_ov_get(ov,0);
            if(mc && mc->kind==1){cj2_io_add(11);if(bytes)*bytes=mc->payload_len;sr176_ov_clear(ov);}
            else {
                VRECV_TRACK *t=vfind_recv(ov);
                cj2_io_add(t?11:12);
                if(t){
                    DWORD count=sr177_finish_recv(t,bytes?*bytes:0);
                    if(bytes)*bytes=count;
                    vclear_recv(t);
                }
                sr176_ov_clear(ov);
            }
        }
        return r;
    }
}
EXPORT INT STDCALL XSocketWSAGetLastError(void){trace_line("XSocketWSAGetLastError"); P_WSAGetLastError f=(P_WSAGetLastError)wsproc("WSAGetLastError"); {INT code=f?f():10093;nd1_error((DWORD)code);return code;} }
EXPORT HANDLE STDCALL XWSACreateEvent(void){trace_line("XWSACreateEvent"); P_WSACreateEvent f=(P_WSACreateEvent)wsproc("WSACreateEvent"); return f?f():0; }
EXPORT BOOL STDCALL XWSACloseEvent(HANDLE h){trace_line("XWSACloseEvent"); P_WSACloseEvent f=(P_WSACloseEvent)wsproc("WSACloseEvent"); return f?f(h):0; }
EXPORT BOOL STDCALL XWSASetEvent(HANDLE h){trace_line("XWSASetEvent"); P_WSASetEvent f=(P_WSASetEvent)wsproc("WSASetEvent"); return f?f(h):0; }
EXPORT BOOL STDCALL XWSAResetEvent(HANDLE h){trace_line("XWSAResetEvent"); P_WSAResetEvent f=(P_WSAResetEvent)wsproc("WSAResetEvent"); return f?f(h):0; }
EXPORT DWORD STDCALL XWSAWaitForMultipleEvents(DWORD n,const HANDLE* e,BOOL all,DWORD ms,BOOL alert){trace_line("XWSAWaitForMultipleEvents"); P_WSAWaitForMultipleEvents f=(P_WSAWaitForMultipleEvents)wsproc("WSAWaitForMultipleEvents"); return f?f(n,e,all,ms,alert):0xFFFFFFFFUL; }
EXPORT DWORD STDCALL XSocketHTONL(DWORD x){trace_line("XSocketHTONL"); P_htonl f=(P_htonl)wsproc("htonl"); return f?f(x):x; }
EXPORT WORD STDCALL XSocketHTONS(WORD x){trace_line("XSocketHTONS"); P_htons f=(P_htons)wsproc("htons"); return f?f(x):(WORD)((x>>8)|(x<<8)); }
EXPORT DWORD STDCALL XSocketNTOHL(DWORD x){trace_line("XSocketNTOHL"); P_ntohl f=(P_ntohl)wsproc("ntohl"); return f?f(x):x; }
EXPORT WORD STDCALL XSocketNTOHS(WORD x){trace_line("XSocketNTOHS"); P_ntohs f=(P_ntohs)wsproc("ntohs"); return f?f(x):(WORD)((x>>8)|(x<<8)); }
EXPORT INT STDCALL XWSACancelOverlappedIO(SOCKET s){trace_line("XWSACancelOverlappedIO");cj2_io_add(4); (void)s; return 0; }


typedef struct {
    DWORD pid,site,obj,f4,f8,fc,f10,gstate,gblock;
} M43_ROW;

#define M43_MAX 128
static M43_ROW g_m43[M43_MAX];
static DWORD g_m43_n=0,g_m43_inst=0;
static DWORD g_m43_c1=0,g_m43_c2=0;
static DWORD g_m43_vtbl1=0,g_m43_vtbl2=0;
static DWORD *g_m43_gstate=0;
static BYTE *g_m43_gblock=0;

static void m43_cap(DWORD site,void *obj){
    M43_ROW*r; BYTE*o=(BYTE*)obj;
    if(!o || g_m43_n>=M43_MAX)return;
    r=&g_m43[g_m43_n++];
    r->pid=local_instance_tag();
    r->site=site;
    r->obj=(DWORD)o;
    r->f4=*(DWORD*)(o+4);
    r->f8=*(DWORD*)(o+8);
    r->fc=*(DWORD*)(o+0xC);
    r->f10=*(DWORD*)(o+0x10);
    r->gstate=g_m43_gstate?*g_m43_gstate:0xFFFFFFFF;
    r->gblock=g_m43_gblock?*g_m43_gblock:0xFFFFFFFF;
}

/* 73C50F: C7 00 <relocated-vtable>
   EAX is the event object.
*/
__declspec(naked) static void m43_h1(void){
    __asm{
        pushfd
        pushad
        push eax
        push 1
        call m43_cap
        add esp,8
        popad
        popfd
        mov edx,dword ptr [g_m43_vtbl1]
        mov dword ptr [eax],edx
        jmp dword ptr [g_m43_c1]
    }
}

/* 73EF7A: C7 00 <relocated-vtable>
   EAX is the event object.
*/
__declspec(naked) static void m43_h2(void){
    __asm{
        pushfd
        pushad
        push eax
        push 2
        call m43_cap
        add esp,8
        popad
        popfd
        mov edx,dword ptr [g_m43_vtbl2]
        mov dword ptr [eax],edx
        jmp dword ptr [g_m43_c2]
    }
}

static int m43_patch(BYTE*p,DWORD len,void*hook,DWORD*cont){
    DWORD old=0,rel,i;
    if(len<5 || !pVirtualProtect(p,len,0x40,&old))return 0;
    *cont=(DWORD)(p+len);
    rel=(DWORD)((BYTE*)hook-(p+5));
    p[0]=0xE9; *(DWORD*)(p+1)=rel;
    for(i=5;i<len;i++)p[i]=0x90;
    {DWORD t=0;pVirtualProtect(p,len,old,&t);}
    return 1;
}

static void m43_dump(void){
    char n[16]; DWORD i;
    if(!g_m43_n)return;
    append_line("=== MESSAGE_CONSTRUCT_043_BEGIN ===");
    for(i=0;i<g_m43_n;i++){M43_ROW*r=&g_m43[i];
        append_text("M43 pid=");u32hex(n,r->pid);append_text(n);
        append_text(" site=");u32hex(n,r->site);append_text(n);
        append_text(" obj=");u32hex(n,r->obj);append_text(n);
        append_text(" f4=");u32hex(n,r->f4);append_text(n);
        append_text(" f8=");u32hex(n,r->f8);append_text(n);
        append_text(" fc=");u32hex(n,r->fc);append_text(n);
        append_text(" f10=");u32hex(n,r->f10);append_text(n);
        append_text(" gs=");u32hex(n,r->gstate);append_text(n);
        append_text(" gb=");u32hex(n,r->gblock);append_text(n);
        append_text("\r\n");
    }
    append_line("=== MESSAGE_CONSTRUCT_043_END ===");
    g_m43_n=0;
}

static void install_m43_once(void){
    HMODULE exe; BYTE*p1,*p2,*gate;
    if(g_m43_inst)return; g_m43_inst=1;
    if(!pVirtualProtect && !init_kernel()){append_line("M43 init fail");return;}
    exe=find_module("Shadowrun.exe"); if(!exe){append_line("M43 exe missing");return;}

    p1=(BYTE*)exe+0x33D50F; /* VA 73C50F */
    p2=(BYTE*)exe+0x33FF7A; /* VA 73EF7A */
    gate=(BYTE*)exe+0x02D683; /* known ASLR-safe gate */

    if(gate[0]==0x83 && gate[1]==0x3D && gate[6]==0x07){
        g_m43_gstate=*(DWORD**)(gate+2);
        g_m43_gblock=(BYTE*)((BYTE*)g_m43_gstate + (0x01940F64-0x019401C8));
    }

    if(p1[0]!=0xC7 || p1[1]!=0x00){append_line("M43 site1 mismatch");return;}
    if(p2[0]!=0xC7 || p2[1]!=0x00){append_line("M43 site2 mismatch");return;}

    g_m43_vtbl1=*(DWORD*)(p1+2);
    g_m43_vtbl2=*(DWORD*)(p2+2);

    if(!m43_patch(p1,6,(void*)m43_h1,&g_m43_c1)){append_line("M43 patch1 fail");return;}
    if(!m43_patch(p2,6,(void*)m43_h2,&g_m43_c2)){append_line("M43 patch2 fail");return;}

    append_line("M43 043 installed 73C50F 73EF7A");
}



/* ----- selector198.4 dedicated-browser raw map/type bridge -----
   The Locator parser already stores 0x40008226 at parsed+0xA4 and the
   0x40008228..2E strings in the seven-entry array at parsed+0xB4.  Stock
   browser row construction initializes output+0x128/+0x12C to "???" and
   replaces them only when the encoded 0x40008227 content-id vector resolves
   through the original GFWL-era content database.  Our directory deliberately
   carries arbitrary map/type text, so bridge those already-parsed strings into
   the two stock row strings after the legacy lookup has had its chance.

   This touches browser presentation only.  Locator data, QoS, join/session
   state, and selector197 gameplay transport remain unchanged. */
static volatile DWORD g_m1984_inst=0;
static DWORD g_m1984_cont=0,g_m1984_assign=0;
#include "browser_map2.inc"
#include "browser_ui1.inc"
__declspec(naked) static void m1984_map_bridge_wrap(void){__asm{
    pushfd
    pushad

    /* 0x40008226 -> parsed +0xA4 -> output +0x128 */
    mov eax,dword ptr [edi+0A4h]
    test eax,eax
    jz m1984_skip_map
    cmp word ptr [eax],0
    je m1984_skip_map
    push eax
    lea ecx,[esi+0128h]
    call dword ptr [g_m1984_assign]
m1984_skip_map:

    /* 0x40008228 is element zero of parsed string array +0xB4. */
    mov eax,dword ptr [edi+0B4h]
    test eax,eax
    jz m1984_skip_type
    mov eax,dword ptr [eax]
    test eax,eax
    jz m1984_skip_type
    cmp word ptr [eax],0
    je m1984_skip_type
    push eax
    lea ecx,[esi+012Ch]
    call dword ptr [g_m1984_assign]
m1984_skip_type:
    mov ebx,esp
    sub esp,210h
    and esp,0FFFFFFF0h
    fxsave [esp]
    fninit
    cld
    push esi
    call bm2_row_fallback
    add esp,4
    fxrstor [esp]
    mov esp,ebx

    popad
    popfd
    /* replay overwritten instruction at RVA 0x00059251 */
    lea eax,[edi+0B4h]
    jmp dword ptr [g_m1984_cont]
}}
static void m1984_install(void){
    BYTE *exe,*q;DWORD oldp,tmp,i;
    static const BYTE sig[6]={0x8D,0x87,0xB4,0x00,0x00,0x00};
    if(g_m1984_inst)return;g_m1984_inst=1;
    if(!pVirtualProtect&&!init_kernel()){append_line("M1984 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M1984 exe missing");return;}
    q=exe+0x00059251UL;
    for(i=0;i<6;i++)if(q[i]!=sig[i]){append_line("M1984 row-map signature mismatch; not installed");return;}
    g_m1984_assign=(DWORD)(ULONG_PTR)(exe+0x00067860UL);
    g_m1984_cont=(DWORD)(ULONG_PTR)(q+6);
    if(!pVirtualProtect(q,6,0x40,&oldp)){append_line("M1984 protect fail");return;}
    q[0]=0xE9;*(DWORD*)(q+1)=(DWORD)(ULONG_PTR)m1984_map_bridge_wrap-(DWORD)(ULONG_PTR)(q+5);q[5]=0x90;
    pVirtualProtect(q,6,oldp,&tmp);
    append_line("M1984 browser raw map/type bridge installed RVA59251");
    append_line("BM2 packaged-client browser map/mode fallback; display only");
}

/* ----- 1.40 dedicated-browser parsed-row completion tracer -----
   Selector138 proved the injected Locator row parses without fault but the
   UI still renders an empty list.  Hook Shadowrun's row-conversion epilogue
   at RVA 0x002F0A1D, before the temporary parsed object is destroyed, and
   snapshot its key fields plus the caller stack.  Diagnostic only. */
#define M140_MAX 8
typedef struct {
    DWORD pid,obj,sp;
    DWORD a0,a4,a8,ac,b0,b4,b8,bc;
    DWORD f1f0,f1f4,f1f8,f1fc;
    DWORD f270,f274,f278,f27c;
    DWORD stk[32];
} M140_ROW;
static M140_ROW g_m140[M140_MAX]; static DWORD g_m140_n=0,g_m140_hits=0,g_m140_inst=0,g_m140_cont=0;
static void m140_cap(void*vo,DWORD*sp){
    BYTE*o=(BYTE*)vo; M140_ROW*r; DWORD i;
    g_m140_hits++;
    if(!o||!sp||g_m140_n>=M140_MAX)return;
    r=&g_m140[g_m140_n++]; mem_zero(r,sizeof(*r));
    r->pid=local_instance_tag(); r->obj=(DWORD)(ULONG_PTR)o; r->sp=(DWORD)(ULONG_PTR)sp;
    r->a0=*(DWORD*)(o+0xA0); r->a4=*(DWORD*)(o+0xA4); r->a8=*(DWORD*)(o+0xA8); r->ac=*(DWORD*)(o+0xAC);
    r->b0=*(DWORD*)(o+0xB0); r->b4=*(DWORD*)(o+0xB4); r->b8=*(DWORD*)(o+0xB8); r->bc=*(DWORD*)(o+0xBC);
    r->f1f0=*(DWORD*)(o+0x1F0); r->f1f4=*(DWORD*)(o+0x1F4); r->f1f8=*(DWORD*)(o+0x1F8); r->f1fc=*(DWORD*)(o+0x1FC);
    r->f270=*(DWORD*)(o+0x270); r->f274=*(DWORD*)(o+0x274); r->f278=*(DWORD*)(o+0x278); r->f27c=*(DWORD*)(o+0x27C);
    for(i=0;i<32;i++)r->stk[i]=sp[i];
}
__declspec(naked) static void m140_rowdone_wrap(void){__asm{
    pushfd
    pushad
    lea eax,[esp+24h]
    push eax
    push esi
    call m140_cap
    add esp,8
    popad
    popfd
    mov esi,dword ptr [esp+14h]
    lea eax,[esi+18h]
    jmp dword ptr [g_m140_cont]
}}
static void m140_dump(void){
    DWORD i,j;char n[16]; append_line("=== BROWSER_PARSED_ROW_140_BEGIN ===");
    append_text("M140 HITS=");u32hex(n,g_m140_hits);append_text(n);append_text(" ROWS=");u32hex(n,g_m140_n);append_line(n);
    for(i=0;i<g_m140_n;i++){M140_ROW*r=&g_m140[i];
        append_text("M140 pid=");u32hex(n,r->pid);append_text(n);append_text(" OBJ=");u32hex(n,r->obj);append_text(n);append_text(" SP=");u32hex(n,r->sp);append_text(n);
        append_text(" A0=");u32hex(n,r->a0);append_text(n);append_text(" A4=");u32hex(n,r->a4);append_text(n);append_text(" A8=");u32hex(n,r->a8);append_text(n);append_text(" AC=");u32hex(n,r->ac);append_text(n);
        append_text(" B0=");u32hex(n,r->b0);append_text(n);append_text(" B4=");u32hex(n,r->b4);append_text(n);append_text(" B8=");u32hex(n,r->b8);append_text(n);append_text(" BC=");u32hex(n,r->bc);append_line(n);
        append_text("M140V 1F0=");u32hex(n,r->f1f0);append_text(n);append_text(" 1F4=");u32hex(n,r->f1f4);append_text(n);append_text(" 1F8=");u32hex(n,r->f1f8);append_text(n);append_text(" 1FC=");u32hex(n,r->f1fc);append_text(n);
        append_text(" 270=");u32hex(n,r->f270);append_text(n);append_text(" 274=");u32hex(n,r->f274);append_text(n);append_text(" 278=");u32hex(n,r->f278);append_text(n);append_text(" 27C=");u32hex(n,r->f27c);append_line(n);
        for(j=0;j<32;j+=8){append_text("M140S ");u32hex(n,j*4);append_text(n);append_text(":");for(DWORD k=0;k<8;k++){append_text(" ");u32hex(n,r->stk[j+k]);append_text(n);}append_text("\r\n");}
    }
    append_line("=== BROWSER_PARSED_ROW_140_END ===");
}
static void install_m140_once(void){
    BYTE*exe,*p;DWORD old,tmp,i;static const BYTE sig[7]={0x8B,0x74,0x24,0x14,0x8D,0x46,0x18};
    if(g_m140_inst)return;g_m140_inst=1;if(!pVirtualProtect&&!init_kernel()){append_line("M140 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M140 exe missing");return;}
    p=exe+0x2F0A1D;for(i=0;i<7;i++)if(p[i]!=sig[i]){append_line("M140 B10A1D mismatch; not installed");return;}
    g_m140_cont=(DWORD)(ULONG_PTR)(p+7);if(!pVirtualProtect(p,7,0x40,&old)){append_line("M140 protect fail");return;}
    p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)m140_rowdone_wrap-(DWORD)(ULONG_PTR)(p+5);p[5]=p[6]=0x90;pVirtualProtect(p,7,old,&tmp);
    append_line("M140 parsed-row completion tracer installed B10A1D");
}


/* ----- 1.43 dedicated-browser visibility-gate tracer -----
   Observation-only in selector162.  The candidate WORD produced by the
   Locator row must naturally equal manager WORD [esi+0x2E4]. */
#define M143_MAX 8
typedef struct {
    DWORD pid,sp,mgr;
    DWORD cand16,want16,list_base,list_count,key0,key1;
} M143_ROW;
static M143_ROW g_m143[M143_MAX]; static DWORD g_m143_n=0,g_m143_hits=0,g_m143_gate_hits=0,g_m143_inst=0;
static DWORD g_m143_cont1=0,g_m143_cont2=0; static BYTE g_m143_gateval[M143_MAX];
static void m143_cap_entry(BYTE*m,DWORD*sp){
    M143_ROW*r;
    g_m143_hits++;
    if(!m||!sp||g_m143_n>=M143_MAX)return;
    r=&g_m143[g_m143_n++];
    r->pid=local_instance_tag(); r->sp=(DWORD)(ULONG_PTR)sp; r->mgr=(DWORD)(ULONG_PTR)m;
    r->cand16=(DWORD)(*(WORD*)((BYTE*)sp+0x2B8));
    r->want16=(DWORD)(*(WORD*)(m+0x2E4));
    r->list_base=*(DWORD*)(m+0x50); r->list_count=*(DWORD*)(m+0x54);
    r->key0=*(DWORD*)((BYTE*)sp+0x44); r->key1=*(DWORD*)((BYTE*)sp+0x48);
}
static void m143_cap_gate(DWORD*sp){
    DWORD i=g_m143_gate_hits++;
    if(sp && i<M143_MAX) g_m143_gateval[i]=*(BYTE*)((BYTE*)sp+0x13);
}
__declspec(naked) static void m143_entry_wrap(void){__asm{
    pushfd
    sub esp,10h
    movups [esp],xmm0
    pushad
    lea eax,[esp+34h]
    push eax
    push esi
    call m143_cap_entry
    add esp,8
    popad
    movups xmm0,[esp]
    add esp,10h
    popfd
    /* IMPORTANT: no selector146 force here. Replay stock instruction only. */
    mov ax,word ptr [esp+2B8h]
    jmp dword ptr [g_m143_cont1]
}}
__declspec(naked) static void m143_gate_wrap(void){__asm{
    pushfd
    pushad
    lea eax,[esp+24h]
    push eax
    call m143_cap_gate
    add esp,4
    popad
    popfd
    cmp byte ptr [esp+13h],0
    jmp dword ptr [g_m143_cont2]
}}
static void m143_dump(void){
    DWORD i; char n[16];
    append_line("=== BROWSER_VISIBILITY_GATE_143_BEGIN ===");
    append_text("M143 HITS=");u32hex(n,g_m143_hits);append_text(n);append_text(" ROWS=");u32hex(n,g_m143_n);append_text(n);append_text(" GATEHITS=");u32hex(n,g_m143_gate_hits);append_line(n);
    for(i=0;i<g_m143_n;i++){M143_ROW*r=&g_m143[i];
        append_text("M143 pid=");u32hex(n,r->pid);append_text(n);append_text(" SP=");u32hex(n,r->sp);append_text(n);append_text(" MGR=");u32hex(n,r->mgr);append_text(n);
        append_text(" CAND16=");u32hex(n,r->cand16);append_text(n);append_text(" WANT16=");u32hex(n,r->want16);append_text(n);append_text(" EQ=");u32hex(n,(r->cand16==r->want16)?1:0);append_text(n);
        append_text(" LIST=");u32hex(n,r->list_base);append_text(n);append_text(" COUNT=");u32hex(n,r->list_count);append_text(n);append_text(" KEY0=");u32hex(n,r->key0);append_text(n);append_text(" KEY1=");u32hex(n,r->key1);append_line(n);
    }
    for(i=0;i<g_m143_gate_hits && i<M143_MAX;i++){append_text("M143G idx=");u32hex(n,i);append_text(n);append_text(" PASSBYTE=");u32hex(n,(DWORD)g_m143_gateval[i]);append_line(n);}
    append_line("=== BROWSER_VISIBILITY_GATE_143_END ===");
}
static void install_m143_once(void){
    BYTE*exe,*p1,*p2; DWORD old,tmp,i; static const BYTE sig1[8]={0x66,0x8B,0x84,0x24,0xB8,0x02,0x00,0x00}; static const BYTE sig2[5]={0x80,0x7C,0x24,0x13,0x00};
    if(g_m143_inst)return; g_m143_inst=1; if(!pVirtualProtect&&!init_kernel()){append_line("M143 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe"); if(!exe){append_line("M143 exe missing");return;}
    p1=exe+0x2F3627; p2=exe+0x2F3673;
    for(i=0;i<8;i++)if(p1[i]!=sig1[i]){append_line("M143 entry mismatch; not installed");return;}
    for(i=0;i<5;i++)if(p2[i]!=sig2[i]){append_line("M143 gate mismatch; not installed");return;}
    g_m143_cont1=(DWORD)(ULONG_PTR)(p1+8); g_m143_cont2=(DWORD)(ULONG_PTR)(p2+5);
    if(!pVirtualProtect(p1,8,0x40,&old)){append_line("M143 entry protect fail");return;}
    p1[0]=0xE9; *(DWORD*)(p1+1)=(DWORD)(ULONG_PTR)m143_entry_wrap-(DWORD)(ULONG_PTR)(p1+5); p1[5]=p1[6]=p1[7]=0x90; pVirtualProtect(p1,8,old,&tmp);
    if(!pVirtualProtect(p2,5,0x40,&old)){append_line("M143 gate protect fail");return;}
    p2[0]=0xE9; *(DWORD*)(p2+1)=(DWORD)(ULONG_PTR)m143_gate_wrap-(DWORD)(ULONG_PTR)(p2+5); pVirtualProtect(p2,5,old,&tmp);
    append_line("M143 visibility-gate tracer installed B13627 B13673 (observation only)");
}

/* ----- 0.45 reconstructed message-handshake callback probes ----- */
static DWORD g_n45_join_request=0,g_n45_join_response=0,g_n45_rep_request=0,g_n45_rep_response=0;
static DWORD g_n45_inst=0;
static DWORD g_n45_orig_join_request=0,g_n45_orig_join_response=0,g_n45_orig_rep_request=0,g_n45_orig_rep_response=0;

__declspec(naked) static void n45_h_join_request(void){
    __asm{
        pushfd
        pushad
        push ecx
        push 4
        call m43_cap
        add esp,8
        inc dword ptr [g_n45_join_request]
        popad
        popfd
        jmp dword ptr [g_n45_orig_join_request]
    }
}
__declspec(naked) static void n45_h_join_response(void){
    __asm{
        pushfd
        pushad
        push ecx
        push 5
        call m43_cap
        add esp,8
        inc dword ptr [g_n45_join_response]
        popad
        popfd
        jmp dword ptr [g_n45_orig_join_response]
    }
}
__declspec(naked) static void n45_h_rep_request(void){
    __asm{
        pushfd
        pushad
        push ecx
        push 6
        call m43_cap
        add esp,8
        inc dword ptr [g_n45_rep_request]
        popad
        popfd
        jmp dword ptr [g_n45_orig_rep_request]
    }
}
__declspec(naked) static void n45_h_rep_response(void){
    __asm{
        pushfd
        pushad
        push ecx
        push 7
        call m43_cap
        add esp,8
        inc dword ptr [g_n45_rep_response]
        popad
        popfd
        jmp dword ptr [g_n45_orig_rep_response]
    }
}

static int n45_patch_slot(DWORD *slot,DWORD hook,DWORD *orig){
    DWORD old=0,t=0;
    if(!pVirtualProtect(slot,4,0x40,&old))return 0;
    *orig=*slot; *slot=hook;
    pVirtualProtect(slot,4,old,&t);
    return 1;
}

static void install_n45_once(void){
    BYTE *exe; DWORD *s1,*s2,*s3,*s4;
    if(g_n45_inst)return; g_n45_inst=1;
    if(!pVirtualProtect && !init_kernel()){append_line("N45 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe"); if(!exe){append_line("N45 exe missing");return;}
    s1=(DWORD*)(exe+0xB34828); /* vtable slot -> 64DEB0 join request */
    s2=(DWORD*)(exe+0xB33F2C); /* vtable slot -> 6512A0 join response */
    s3=(DWORD*)(exe+0xB3465C); /* vtable slot -> 6587B0 replication request */
    s4=(DWORD*)(exe+0xB34680); /* vtable slot -> 6587C0 replication response */
    if(*s1!=(DWORD)(exe+0x24DEB0) || *s2!=(DWORD)(exe+0x2512A0) ||
       *s3!=(DWORD)(exe+0x2587B0) || *s4!=(DWORD)(exe+0x2587C0)){
        append_line("N45 vtable mismatch; not installed"); return;
    }
    if(!n45_patch_slot(s1,(DWORD)n45_h_join_request,&g_n45_orig_join_request) ||
       !n45_patch_slot(s2,(DWORD)n45_h_join_response,&g_n45_orig_join_response) ||
       !n45_patch_slot(s3,(DWORD)n45_h_rep_request,&g_n45_orig_rep_request) ||
       !n45_patch_slot(s4,(DWORD)n45_h_rep_response,&g_n45_orig_rep_response)){
        append_line("N45 protection failed; not installed"); return;
    }
    append_line("N45 installed join-request join-response replication-request replication-response");
}

static void n45_dump(void){ char n[16];
    append_text("N45 COUNTS join_request=");u32hex(n,g_n45_join_request);append_text(n);
    append_text(" join_response=");u32hex(n,g_n45_join_response);append_text(n);
    append_text(" replication_request=");u32hex(n,g_n45_rep_request);append_text(n);
    append_text(" replication_response=");u32hex(n,g_n45_rep_response);append_line(n);
}


/* ----- SYNC1: post-Ready StartReplication gate timing -----
   QUIET2 showed lobby admission is immediate, but the client then waits in the
   dedicated match while ID5 StartReplicationRequest is retried.  Trace only
   the two calls inside Shadowrun.exe 0x64DF10:
       0x64DF1D -> 0x646FD0 lookup
       0x64DF29 -> 0x641860 consume (only when lookup succeeds)
   This intentionally emits only one compact line per low-frequency gate event
   so it does not re-enable the packet-hot-path logging QUIET2 suppressed. */
static DWORD g_sync1_lookup_fn=0,g_sync1_consume_fn=0,g_sync1_inst=0;
static volatile DWORD g_sync1_lookup_count=0,g_sync1_consume_count=0;
static DWORD g_sync3_queue_fn=0,g_sync3_queue_cont=0;
static volatile DWORD g_sync3_queue_count=0;
static volatile DWORD g_sync4_active=0;
static void sync1_lookup_after(DWORD self,DWORD ret){
    char n[16]; DWORD c=++g_sync1_lookup_count;
    append_text("SYNC1 LOOKUP t_ms=");u32hex(n,pGetTickCount?pGetTickCount():0);append_text(n);
    append_text(" n=");u32hex(n,c);append_text(n);
    append_text(" self=");u32hex(n,self);append_text(n);
    append_text(" ret=");u32hex(n,ret);append_line(n);
}
static void sync1_consume_before(DWORD target,DWORD self){
    char n[16]; DWORD c=++g_sync1_consume_count; DWORD state68=0,af8=0;
    if(target){state68=*(DWORD*)(ULONG_PTR)(target+0x68);af8=*(BYTE*)(ULONG_PTR)(target+0xAF8);}
    append_text("SYNC3 GATE t_ms=");u32hex(n,pGetTickCount?pGetTickCount():0);append_text(n);
    append_text(" n=");u32hex(n,c);append_text(n);
    append_text(" target=");u32hex(n,target);append_text(n);
    append_text(" state68=");u32hex(n,state68);append_text(n);
    append_text(" af8=");u32hex(n,af8);append_text(n);
    append_text(" self=");u32hex(n,self);append_line(n);
}
static void sync1_consume_after(DWORD target,DWORD self,DWORD ret){
    char n[16];
    append_text("SYNC1 CONSUME_EXIT t_ms=");u32hex(n,pGetTickCount?pGetTickCount():0);append_text(n);
    append_text(" target=");u32hex(n,target);append_text(n);
    append_text(" self=");u32hex(n,self);append_text(n);
    append_text(" eax=");u32hex(n,ret);append_line(n);
}
/* Replacement for CALL 0x646FD0 at Shadowrun.exe 0x64DF1D. */
__declspec(naked) static void sync1_lookup_wrap(void){__asm{
    mov edx,dword ptr [esp+4]
    push edx
    call dword ptr [g_sync1_lookup_fn]
    mov edx,dword ptr [esp+4]
    sub edx,68h
    pushfd
    pushad
    mov eax,dword ptr [esp+1Ch]
    mov edx,dword ptr [esp+14h]
    push eax
    push edx
    call sync1_lookup_after
    add esp,8
    popad
    popfd
    ret 4
}}
/* Replacement for CALL 0x641860 at Shadowrun.exe 0x64DF29. */
__declspec(naked) static void sync1_consume_wrap(void){__asm{
    push ecx
    push dword ptr [esp+8]
    pushfd
    pushad
    mov eax,dword ptr [esp+28h]
    mov edx,dword ptr [esp+30h]
    push edx
    push eax
    call sync1_consume_before
    add esp,8
    popad
    popfd
    call dword ptr [g_sync1_consume_fn]
    pushfd
    pushad
    mov eax,dword ptr [esp+24h]
    mov edx,dword ptr [esp+2Ch]
    mov ecx,dword ptr [esp+1Ch]
    push ecx
    push edx
    push eax
    call sync1_consume_after
    add esp,0Ch
    popad
    popfd
    add esp,4
    ret 4
}}

/* SYNC3: 0x641860 reaches 0x65FC30 only when target+0x68 == 7 and
   target+0xAF8 != 0.  Trace that actual downstream queue call as confirmation. */
static void sync3_queue_note(DWORD ecx,DWORD arg1,DWORD arg2){
    char n[16]; DWORD c=++g_sync3_queue_count;
    append_text("SYNC3 QUEUE t_ms=");u32hex(n,pGetTickCount?pGetTickCount():0);append_text(n);
    append_text(" n=");u32hex(n,c);append_text(n);
    append_text(" ecx=");u32hex(n,ecx);append_text(n);
    append_text(" arg1=");u32hex(n,arg1);append_text(n);
    append_text(" arg2=");u32hex(n,arg2);append_line(n);
}
__declspec(naked) static void sync3_queue_wrap(void){__asm{
    pushfd
    pushad
    mov eax,dword ptr [esp+18h] /* saved ECX */
    mov edx,dword ptr [esp+24h] /* original arg1 */
    mov ecx,dword ptr [esp+28h] /* original arg2 */
    push ecx
    push edx
    push eax
    call sync3_queue_note
    add esp,0Ch
    popad
    popfd
    mov dword ptr [g_sync4_active],1
    call dword ptr [g_sync3_queue_fn]
    mov dword ptr [g_sync4_active],0
    jmp dword ptr [g_sync3_queue_cont]
}}

static int sync1_patch_call(BYTE*p,const BYTE sig[5],DWORD hook){
    DWORD i,old=0,tmp=0;for(i=0;i<5;i++)if(p[i]!=sig[i])return 0;
    if(!pVirtualProtect(p,5,0x40,&old))return 0;
    p[0]=0xE8;*(DWORD*)(p+1)=hook-(DWORD)(ULONG_PTR)(p+5);
    pVirtualProtect(p,5,old,&tmp);return 1;
}
static void install_sync1_once(void){
    BYTE*exe;static const BYTE s1[5]={0xE8,0xAE,0x90,0xFF,0xFF};
    static const BYTE s2[5]={0xE8,0x32,0x39,0xFF,0xFF};
    if(g_sync1_inst)return;g_sync1_inst=1;
    if(!pVirtualProtect&&!init_kernel()){append_line("SYNC1 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("SYNC1 exe missing");return;}
    g_sync1_lookup_fn=(DWORD)(ULONG_PTR)(exe+0x246FD0);
    g_sync1_consume_fn=(DWORD)(ULONG_PTR)(exe+0x241860);
    g_sync3_queue_fn=(DWORD)(ULONG_PTR)(exe+0x25FC30);
    g_sync3_queue_cont=(DWORD)(ULONG_PTR)(exe+0x2418B6);
    if(!sync1_patch_call(exe+0x24DF1D,s1,(DWORD)(ULONG_PTR)sync1_lookup_wrap)){
        append_line("SYNC1 lookup callsite mismatch; not installed");return;
    }
    if(!sync1_patch_call(exe+0x24DF29,s2,(DWORD)(ULONG_PTR)sync1_consume_wrap)){
        append_line("SYNC1 consume callsite mismatch; lookup-only installed");return;
    }
    {
        BYTE*q=exe+0x2418B1; static const BYTE qs[5]={0xE8,0x7A,0xE3,0x01,0x00}; DWORD old=0,tmp=0;
        if(q[0]==qs[0]&&q[1]==qs[1]&&q[2]==qs[2]&&q[3]==qs[3]&&q[4]==qs[4]&&pVirtualProtect(q,5,0x40,&old)){
            q[0]=0xE9;*(DWORD*)(q+1)=(DWORD)(ULONG_PTR)sync3_queue_wrap-(DWORD)(ULONG_PTR)(q+5);
            pVirtualProtect(q,5,old,&tmp);
            append_line("SYNC3 queue hook installed at 6418B1 -> 65FC30");
        }else append_line("SYNC3 queue callsite mismatch; gate logging only");
    }
    append_line("SYNC5 199.22.32 installed: SYNC4 queue path + bounded 665815 XWSASendTo result tracing; QUIET2 preserved");
}

/* ----- 0.46 join-response -> replication transition probe ----- */
typedef struct {
    DWORD pid,site,mgr,state68,status80,f60,af8,e04,e28,e20,e24;
} M46_ROW;
#define M46_MAX 32
static M46_ROW g_m46[M46_MAX];
static DWORD g_m46_n=0,g_m46_inst=0,g_m46_cont=0,g_m46_handler=0;
static DWORD g_join_mgr=0;

static void m46_cap(DWORD site,void *vp){
    BYTE*m=(BYTE*)vp; M46_ROW*r; DWORD e28;
    if(!m || g_m46_n>=M46_MAX)return;
    r=&g_m46[g_m46_n++];
    r->pid=local_instance_tag(); r->site=site; r->mgr=(DWORD)m;
    r->state68=*(DWORD*)(m+0x68);
    r->status80=*(DWORD*)(m+0x80);
    r->f60=*(DWORD*)(m+0xF60);
    r->af8=(DWORD)*(BYTE*)(m+0xAF8);
    r->e04=(DWORD)*(BYTE*)(m+0xE04);
    e28=*(DWORD*)(m+0xE28); r->e28=e28;
    if(e28){ r->e20=*(DWORD*)(e28+0x20); r->e24=*(DWORD*)(e28+0x24); }
    else { r->e20=0xFFFFFFFF; r->e24=0xFFFFFFFF; }
    if(site==2 && r->state68==4 && r->status80==6) g_join_mgr=(DWORD)m;
}

/* Replaces complete 8-byte sequence at 6512B6:
     push esi / mov ecx,eax / call 64E270
   EAX is manager, ESI is join-response object. 64E270 is thiscall and ret 4.
*/
__declspec(naked) static void m46_join_response_gate(void){
    __asm{
        /* before handler */
        pushfd
        pushad
        push eax
        push 1
        call m46_cap
        add esp,8
        popad
        popfd

        /* original semantic sequence; save manager beneath the one stack arg */
        push eax
        push esi
        mov ecx,eax
        call dword ptr [g_m46_handler]

        /* after handler: preserve all returned registers and flags.
           saved manager is 36 bytes below ESP after pushfd+pushad. */
        pushfd
        pushad
        mov eax,dword ptr [esp+36]
        push eax
        push 2
        call m46_cap
        add esp,8
        popad
        popfd
        lea esp,[esp+4]
        jmp dword ptr [g_m46_cont]
    }
}

static void install_m46_once(void){
    BYTE *exe,*p; DWORD old=0,t=0,rel;
    if(g_m46_inst)return; g_m46_inst=1;
    if(!pVirtualProtect && !init_kernel()){append_line("M46 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe"); if(!exe){append_line("M46 exe missing");return;}
    p=exe+0x2512B6;
    if(!(p[0]==0x56 && p[1]==0x8B && p[2]==0xC8 && p[3]==0xE8)){
        append_line("M46 6512B6 mismatch; not installed"); return;
    }
    g_m46_handler=(DWORD)(exe+0x24E270);
    g_m46_cont=(DWORD)(p+8);
    if(!pVirtualProtect(p,8,0x40,&old)){append_line("M46 protection failed");return;}
    rel=(DWORD)((BYTE*)m46_join_response_gate-(p+5));
    p[0]=0xE9; *(DWORD*)(p+1)=rel; p[5]=p[6]=p[7]=0x90;
    pVirtualProtect(p,8,old,&t);
    append_line("M46 046 installed join-response before-after 6512B6");
}

static void m46_dump(void){
    char n[16]; DWORD i;
    if(!g_m46_n)return;
    append_line("=== JOIN_RESPONSE_TRANSITION_046_BEGIN ===");
    for(i=0;i<g_m46_n;i++){M46_ROW*r=&g_m46[i];
        append_text("M46 pid=");u32hex(n,r->pid);append_text(n);
        append_text(" site=");u32hex(n,r->site);append_text(n);
        append_text(" mgr=");u32hex(n,r->mgr);append_text(n);
        append_text(" state68=");u32hex(n,r->state68);append_text(n);
        append_text(" status80=");u32hex(n,r->status80);append_text(n);
        append_text(" F60=");u32hex(n,r->f60);append_text(n);
        append_text(" AF8=");u32hex(n,r->af8);append_text(n);
        append_text(" E04=");u32hex(n,r->e04);append_text(n);
        append_text(" E28=");u32hex(n,r->e28);append_text(n);
        append_text(" E20=");u32hex(n,r->e20);append_text(n);
        append_text(" E24=");u32hex(n,r->e24);append_text(n);
        append_text("\r\n");
    }
    append_line("=== JOIN_RESPONSE_TRANSITION_046_END ===");
    g_m46_n=0;
}



static DWORD local_instance_tag(void);

/* ----- 0.74 joining-manager E28 timestamp setter tracer -----
   63EBD0 is the generic 64-bit timestamp setter for object+20/+24.
   State 4 is blocked while join_mgr->E28 remains {0,0x80000000}.
   Trace calls to this setter without changing its behavior, recording the
   destination, source timestamp, caller, and whether destination is the
   current joining manager's E28 clock object. */
typedef struct { DWORD pid,caller,target,src,lo,hi,join_mgr,join_e28,state68,status80,match; } M74_E28_ROW;
#define M74_E28_MAX 128
static M74_E28_ROW g_m74_e28[M74_E28_MAX];
static DWORD g_m74_e28_n=0,g_m74_e28_cont=0,g_m74_inst=0;
static void m74_e28_cap(DWORD target,DWORD src,DWORD caller){
    M74_E28_ROW*r; BYTE*m=(BYTE*)(ULONG_PTR)g_join_mgr; DWORD je=0;
    if(g_m74_e28_n>=M74_E28_MAX)return;
    r=&g_m74_e28[g_m74_e28_n++];
    r->pid=local_instance_tag(); r->caller=caller; r->target=target; r->src=src;
    r->lo=src?*(DWORD*)(ULONG_PTR)src:0xFFFFFFFFUL;
    r->hi=src?*(DWORD*)(ULONG_PTR)(src+4):0xFFFFFFFFUL;
    r->join_mgr=g_join_mgr;
    if(m){ je=*(DWORD*)(m+0xE28); r->state68=*(DWORD*)(m+0x68); r->status80=*(DWORD*)(m+0x80); }
    else { r->state68=0xFFFFFFFFUL; r->status80=0xFFFFFFFFUL; }
    r->join_e28=je; r->match=(je && target==je)?1:0;
}
static void m74_e28_dump(void){DWORD i;char n[16];append_line("=== E28_TIMESTAMP_SETTER_074_BEGIN ===");append_text("M74E28 HITS=");u32hex(n,g_m74_e28_n);append_line(n);for(i=0;i<g_m74_e28_n;i++){M74_E28_ROW*r=&g_m74_e28[i];append_text("M74E28 pid=");u32hex(n,r->pid);append_text(n);append_text(" caller=");u32hex(n,r->caller);append_text(n);append_text(" target=");u32hex(n,r->target);append_text(n);append_text(" src=");u32hex(n,r->src);append_text(n);append_text(" lo=");u32hex(n,r->lo);append_text(n);append_text(" hi=");u32hex(n,r->hi);append_text(n);append_text(" join_mgr=");u32hex(n,r->join_mgr);append_text(n);append_text(" join_e28=");u32hex(n,r->join_e28);append_text(n);append_text(" state68=");u32hex(n,r->state68);append_text(n);append_text(" status80=");u32hex(n,r->status80);append_text(n);append_text(" MATCH=");u32hex(n,r->match);append_line(n);}append_line("=== E28_TIMESTAMP_SETTER_074_END ===");}
__declspec(naked) static void m74_e28_wrap(void){__asm{
    mov eax,dword ptr [esp+4]
    mov edx,dword ptr [esp]
    pushfd
    pushad
    push edx
    push eax
    push ecx
    call m74_e28_cap
    add esp,12
    popad
    popfd
    mov eax,dword ptr [esp+4]
    mov edx,dword ptr [eax]
    jmp dword ptr [g_m74_e28_cont]
}}
static int m74_patch_setter6(BYTE*p){DWORD old,tmp,i;static const BYTE sig[6]={0x8B,0x44,0x24,0x04,0x8B,0x10};for(i=0;i<6;i++)if(p[i]!=sig[i])return 0;g_m74_e28_cont=(DWORD)(ULONG_PTR)(p+6);if(!pVirtualProtect(p,6,0x40,&old))return 0;p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)m74_e28_wrap-(DWORD)(ULONG_PTR)(p+5);p[5]=0x90;pVirtualProtect(p,6,old,&tmp);return 1;}
static void install_m74_once(void){BYTE*exe;if(g_m74_inst)return;g_m74_inst=1;exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M74 exe missing");return;}if(!m74_patch_setter6(exe+0x23EBD0)){append_line("M74 63EBD0 mismatch; not installed");return;}append_line("M74 E28 timestamp setter tracer installed 63EBD0");}
/* ----- XNet ----- */
static DWORD local_instance_tag(void);
static DWORD rng_state=0x53485255UL;
static DWORD rng_seeded=0;
static BYTE rnd8(void){
    if(!rng_seeded){
        DWORD tag=local_instance_tag();
        rng_state ^= tag;
        rng_state += (tag<<16) | (tag>>16);
        rng_seeded=1;
    }
    rng_state=rng_state*1664525UL+1013904223UL;
    return (BYTE)(rng_state>>24);
}


/* 0.77: trace the exact V174 write at static 0x66DDE8.
   0.76 attempted to hook the function entry at 0x66DCF0, but its validator
   included an absolute-address immediate that the PE loader relocates, so the
   hook never installed.  This hook targets the relocation-invariant six-byte
   instruction itself: 89 AE 74 01 00 00 = mov [esi+174h], ebp.
   Diagnostic only; original store is replayed unchanged. */
typedef struct {
    DWORD pid,obj,caller,new174,old174,f170,f178,f198,join_mgr,state68,status80,ca8,b04;
} M77_ROW;
#define M77_MAX 32
static M77_ROW g_m77[M77_MAX];
static DWORD g_m77_n=0,g_m77_inst=0,g_m77_cont=0;
static void m77_cap(void*vp,DWORD caller,DWORD new174){
    BYTE*o=(BYTE*)vp; BYTE*m=(BYTE*)(ULONG_PTR)g_join_mgr; DWORD ca8=0,b04=0; M77_ROW*r;
    if(!o || !m || g_m77_n>=M77_MAX)return;
    ca8=*(DWORD*)(m+0xCA8); if(!ca8)return;
    b04=*(DWORD*)((BYTE*)(ULONG_PTR)ca8+0xB04); if(!b04 || (DWORD)(ULONG_PTR)o!=b04)return;
    r=&g_m77[g_m77_n++]; mem_zero(r,sizeof(*r));
    r->pid=local_instance_tag(); r->obj=(DWORD)(ULONG_PTR)o; r->caller=caller; r->new174=new174;
    r->old174=*(DWORD*)(o+0x174); r->f170=*(DWORD*)(o+0x170); r->f178=*(DWORD*)(o+0x178); r->f198=*(DWORD*)(o+0x198);
    r->join_mgr=g_join_mgr; r->state68=*(DWORD*)(m+0x68); r->status80=*(DWORD*)(m+0x80); r->ca8=ca8; r->b04=b04;
}
__declspec(naked) static void m77_v174_write_wrap(void){
    __asm{
        /* At 66DDE8: ESI=this/object, EBP=new +174 value.
           The function prolog has pushed 8 dwords, so the original caller
           return address is [entry-ESP+20h].  pushad's saved-ESP is the ESP
           after pushfd, therefore caller = [savedESP+24h]. */
        pushfd
        pushad
        mov eax,dword ptr [esp+0Ch]   /* ESP after pushfd */
        mov edx,dword ptr [eax+24h]   /* original function caller */
        mov eax,dword ptr [esp+08h]   /* saved EBP = new174 */
        push eax
        push edx
        mov eax,dword ptr [esp+0Ch]   /* saved ESI moved by 8 bytes of args */
        push eax
        call m77_cap
        add esp,0Ch
        popad
        popfd
        mov dword ptr [esi+174h],ebp  /* replay overwritten instruction */
        jmp dword ptr [g_m77_cont]
    }
}
static void install_m77_once(void){
    BYTE*exe,*p;DWORD old,tmp,i; static const BYTE sig[6]={0x89,0xAE,0x74,0x01,0x00,0x00};
    if(g_m77_inst)return;g_m77_inst=1; if(!pVirtualProtect&&!init_kernel()){append_line("M77 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M77 exe missing");return;} p=exe+0x26DDE8;
    for(i=0;i<6;i++)if(p[i]!=sig[i]){append_line("M77 66DDE8 mismatch; not installed");return;}
    g_m77_cont=(DWORD)(ULONG_PTR)(p+6); if(!pVirtualProtect(p,6,0x40,&old)){append_line("M77 protect fail");return;}
    p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)m77_v174_write_wrap-(DWORD)(ULONG_PTR)(p+5);p[5]=0x90;
    pVirtualProtect(p,6,old,&tmp); append_line("M77 V174 exact-write tracer installed 66DDE8");
}
static void m77_dump(void){
    DWORD i;char n[16];append_line("=== V174_EXACT_WRITE_077_BEGIN ===");append_text("M77 HITS=");u32hex(n,g_m77_n);append_line(n);
    for(i=0;i<g_m77_n;i++){M77_ROW*r=&g_m77[i];append_text("M77 pid=");u32hex(n,r->pid);append_text(n);append_text(" OBJ=");u32hex(n,r->obj);append_text(n);append_text(" CALLER=");u32hex(n,r->caller);append_text(n);append_text(" OLD174=");u32hex(n,r->old174);append_text(n);append_text(" NEW174=");u32hex(n,r->new174);append_text(n);append_text(" F170=");u32hex(n,r->f170);append_text(n);append_text(" F178=");u32hex(n,r->f178);append_text(n);append_text(" F198=");u32hex(n,r->f198);append_text(n);append_text(" JOIN_MGR=");u32hex(n,r->join_mgr);append_text(n);append_text(" STATE=");u32hex(n,r->state68);append_text(n);append_text(" STATUS=");u32hex(n,r->status80);append_text(n);append_text(" CA8=");u32hex(n,r->ca8);append_text(n);append_text(" B04=");u32hex(n,r->b04);append_line(n);}
    append_line("=== V174_EXACT_WRITE_077_END ===");
}


/* 0.78: trace the watchdog lifecycle that leads to V174=0x10.
   Two relocation-invariant write sites are observed:
     66D8EB: mov [esi+170h], eax      (watchdog state transition)
     66D3BE: mov [esi+188h], ebx / mov [esi+18Ch], eax (initial watchdog timestamp)
   Diagnostic only; all overwritten stores are replayed exactly. */
typedef struct {
    DWORD pid,obj,caller,old170,new170,v174,t188,t18c,arg,arg0,arg4,arg8,argc,join_mgr,state68,status80,ca8,b04;
} M78_STATE_ROW;
typedef struct {
    DWORD pid,obj,caller,old188,old18c,new188,new18c,f170,v174,join_mgr,state68,status80,ca8,b04;
} M78_TS_ROW;
#define M78_MAX 64
static M78_STATE_ROW g_m78s[M78_MAX]; static DWORD g_m78s_n=0;
static M78_TS_ROW g_m78t[M78_MAX]; static DWORD g_m78t_n=0;
static DWORD g_m78_inst=0,g_m78_state_cont=0,g_m78_ts_cont=0;
static int m78_match_join_obj(BYTE*o,BYTE**pm,DWORD*pca8,DWORD*pb04){
    BYTE*m=(BYTE*)(ULONG_PTR)g_join_mgr; DWORD ca8=0,b04=0; if(!o||!m)return 0;
    ca8=*(DWORD*)(m+0xCA8); if(!ca8)return 0; b04=*(DWORD*)((BYTE*)(ULONG_PTR)ca8+0xB04);
    if(!b04 || b04!=(DWORD)(ULONG_PTR)o)return 0; if(pm)*pm=m;if(pca8)*pca8=ca8;if(pb04)*pb04=b04;return 1;
}
static void m78_state_cap(void*vp,DWORD new170,DWORD frame){
    BYTE*o=(BYTE*)vp,*m=0,*arg=0;DWORD ca8=0,b04=0,caller=0;M78_STATE_ROW*r;
    if(g_m78s_n>=M78_MAX||!m78_match_join_obj(o,&m,&ca8,&b04))return;
    if(frame){caller=*(DWORD*)((BYTE*)(ULONG_PTR)frame+4);arg=(BYTE*)(ULONG_PTR)(*(DWORD*)((BYTE*)(ULONG_PTR)frame+8));}
    r=&g_m78s[g_m78s_n++];mem_zero(r,sizeof(*r));r->pid=local_instance_tag();r->obj=(DWORD)(ULONG_PTR)o;r->caller=caller;
    r->old170=*(DWORD*)(o+0x170);r->new170=new170;r->v174=*(DWORD*)(o+0x174);r->t188=*(DWORD*)(o+0x188);r->t18c=*(DWORD*)(o+0x18C);r->arg=(DWORD)(ULONG_PTR)arg;
    /* M102: arg is not guaranteed to be a pointer on this newly reached path. Record it only; do not dereference. */ r->arg0=0;r->arg4=0;r->arg8=0;r->argc=0;
    r->join_mgr=g_join_mgr;r->state68=*(DWORD*)(m+0x68);r->status80=*(DWORD*)(m+0x80);r->ca8=ca8;r->b04=b04;
}
static void m78_ts_cap(void*vp,DWORD new188,DWORD new18c,DWORD frame){
    BYTE*o=(BYTE*)vp,*m=0;DWORD ca8=0,b04=0,caller=0;M78_TS_ROW*r;
    if(g_m78t_n>=M78_MAX||!m78_match_join_obj(o,&m,&ca8,&b04))return; if(frame)caller=*(DWORD*)((BYTE*)(ULONG_PTR)frame+4);
    r=&g_m78t[g_m78t_n++];mem_zero(r,sizeof(*r));r->pid=local_instance_tag();r->obj=(DWORD)(ULONG_PTR)o;r->caller=caller;
    r->old188=*(DWORD*)(o+0x188);r->old18c=*(DWORD*)(o+0x18C);r->new188=new188;r->new18c=new18c;r->f170=*(DWORD*)(o+0x170);r->v174=*(DWORD*)(o+0x174);
    r->join_mgr=g_join_mgr;r->state68=*(DWORD*)(m+0x68);r->status80=*(DWORD*)(m+0x80);r->ca8=ca8;r->b04=b04;
}
__declspec(naked) static void m78_state_wrap(void){__asm{
    pushfd
    pushad
    mov ecx,dword ptr [esp+04h]
    mov eax,dword ptr [esp+1Ch]
    mov edx,dword ptr [esp+08h]
    push edx
    push eax
    push ecx
    call m78_state_cap
    add esp,0Ch
    popad
    popfd
    mov dword ptr [esi+170h],eax
    jmp dword ptr [g_m78_state_cont]
}}
__declspec(naked) static void m78_ts_wrap(void){__asm{
    pushfd
    pushad
    mov ecx,dword ptr [esp+04h]
    mov edx,dword ptr [esp+10h]
    mov eax,dword ptr [esp+1Ch]
    mov ebp,dword ptr [esp+08h]
    push ebp
    push eax
    push edx
    push ecx
    call m78_ts_cap
    add esp,10h
    popad
    popfd
    mov dword ptr [esi+188h],ebx
    mov dword ptr [esi+18Ch],eax
    jmp dword ptr [g_m78_ts_cont]
}}
static void install_m78_once(void){
    BYTE*exe,*p;DWORD old,tmp,i;static const BYTE ss[6]={0x89,0x86,0x70,0x01,0x00,0x00};static const BYTE st[12]={0x89,0x9E,0x88,0x01,0x00,0x00,0x89,0x86,0x8C,0x01,0x00,0x00};
    if(g_m78_inst)return;g_m78_inst=1;if(!pVirtualProtect&&!init_kernel()){append_line("M78 init fail");return;}exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M78 exe missing");return;}
    p=exe+0x26D8EB;for(i=0;i<6;i++)if(p[i]!=ss[i]){append_line("M78 66D8EB mismatch; not installed");return;}g_m78_state_cont=(DWORD)(ULONG_PTR)(p+6);if(!pVirtualProtect(p,6,0x40,&old)){append_line("M78 state protect fail");return;}p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)m78_state_wrap-(DWORD)(ULONG_PTR)(p+5);p[5]=0x90;pVirtualProtect(p,6,old,&tmp);
    p=exe+0x26D3BE;for(i=0;i<12;i++)if(p[i]!=st[i]){append_line("M78 66D3BE mismatch; state-only installed");return;}g_m78_ts_cont=(DWORD)(ULONG_PTR)(p+12);if(!pVirtualProtect(p,12,0x40,&old)){append_line("M78 timestamp protect fail; state-only installed");return;}p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)m78_ts_wrap-(DWORD)(ULONG_PTR)(p+5);for(i=5;i<12;i++)p[i]=0x90;pVirtualProtect(p,12,old,&tmp);
    append_line("M78 watchdog lifecycle tracer installed 66D8EB/66D3BE");
}
static void m78_dump(void){
    DWORD i;char n[16];append_line("=== WATCHDOG_LIFECYCLE_078_BEGIN ===");append_text("M78STATE HITS=");u32hex(n,g_m78s_n);append_line(n);
    for(i=0;i<g_m78s_n;i++){M78_STATE_ROW*r=&g_m78s[i];append_text("M78STATE pid=");u32hex(n,r->pid);append_text(n);append_text(" OBJ=");u32hex(n,r->obj);append_text(n);append_text(" CALLER=");u32hex(n,r->caller);append_text(n);append_text(" OLD170=");u32hex(n,r->old170);append_text(n);append_text(" NEW170=");u32hex(n,r->new170);append_text(n);append_text(" V174=");u32hex(n,r->v174);append_text(n);append_text(" T188=");u32hex(n,r->t188);append_text(n);append_text(" T18C=");u32hex(n,r->t18c);append_text(n);append_text(" ARG=");u32hex(n,r->arg);append_text(n);append_text(" A0=");u32hex(n,r->arg0);append_text(n);append_text(" A4=");u32hex(n,r->arg4);append_text(n);append_text(" A8=");u32hex(n,r->arg8);append_text(n);append_text(" AC=");u32hex(n,r->argc);append_text(n);append_text(" STATE=");u32hex(n,r->state68);append_text(n);append_text(" STATUS=");u32hex(n,r->status80);append_text(n);append_text(" B04=");u32hex(n,r->b04);append_line(n);}
    append_text("M78TS HITS=");u32hex(n,g_m78t_n);append_line(n);for(i=0;i<g_m78t_n;i++){M78_TS_ROW*r=&g_m78t[i];append_text("M78TS pid=");u32hex(n,r->pid);append_text(n);append_text(" OBJ=");u32hex(n,r->obj);append_text(n);append_text(" CALLER=");u32hex(n,r->caller);append_text(n);append_text(" OLD188=");u32hex(n,r->old188);append_text(n);append_text(" OLD18C=");u32hex(n,r->old18c);append_text(n);append_text(" NEW188=");u32hex(n,r->new188);append_text(n);append_text(" NEW18C=");u32hex(n,r->new18c);append_text(n);append_text(" F170=");u32hex(n,r->f170);append_text(n);append_text(" V174=");u32hex(n,r->v174);append_text(n);append_text(" STATE=");u32hex(n,r->state68);append_text(n);append_text(" STATUS=");u32hex(n,r->status80);append_text(n);append_text(" B04=");u32hex(n,r->b04);append_line(n);}
    append_line("=== WATCHDOG_LIFECYCLE_078_END ===");
}



/* 0.83: trace the connection-packet identity comparison that gates B04 state 1 -> 2.
   Static handler 66F4C0 parses a conduit connection packet.  While +170 == 1,
   66F7CC loads packet nonce-low from [esp+28] and compares it with +1A8;
   the following compare uses [esp+2C] versus +1AC.  If both match, 66F89C
   calls 66D790(2) and the conduit becomes connected.
   This hook is deliberately placed on relocation-invariant instructions and
   only records the joining manager's exact B04 object. */
typedef struct {
    DWORD pid,obj,state170,v174,packet_a8,packet_ac,expect_a8,expect_ac,f178,join_mgr,state68,status80,b04;
} M83_ROW;
#define M83_MAX 64
static M83_ROW g_m83[M83_MAX]; static DWORD g_m83_n=0,g_m83_hits=0,g_m83_inst=0,g_m83_cont=0;
static void m83_cap(void*vp,DWORD packet_a8,DWORD packet_ac){
    BYTE*o=(BYTE*)vp,*m=(BYTE*)(ULONG_PTR)g_join_mgr;DWORD ca8=0,b04=0;M83_ROW*r;
    g_m83_hits++;
    if(!o||!m||g_m83_n>=M83_MAX)return;
    ca8=*(DWORD*)(m+0xCA8);if(!ca8)return;b04=*(DWORD*)((BYTE*)(ULONG_PTR)ca8+0xB04);if(!b04||b04!=(DWORD)(ULONG_PTR)o)return;
    r=&g_m83[g_m83_n++];mem_zero(r,sizeof(*r));
    r->pid=local_instance_tag();r->obj=(DWORD)(ULONG_PTR)o;r->state170=*(DWORD*)(o+0x170);r->v174=*(DWORD*)(o+0x174);
    r->packet_a8=packet_a8;r->packet_ac=packet_ac;r->expect_a8=*(DWORD*)(o+0x1A8);r->expect_ac=*(DWORD*)(o+0x1AC);r->f178=*(DWORD*)(o+0x178);
    r->join_mgr=g_join_mgr;r->state68=*(DWORD*)(m+0x68);r->status80=*(DWORD*)(m+0x80);r->b04=b04;
}
__declspec(naked) static void m83_conn_compare_wrap(void){__asm{
    pushfd
    pushad
    /* pushad is 20h bytes; pushfd adds 4. Original [esp+28]/[esp+2C]
       are therefore [esp+4C]/[esp+50] here. */
    mov eax,dword ptr [esp+4Ch]
    mov edx,dword ptr [esp+50h]
    push edx
    push eax
    push esi
    call m83_cap
    add esp,0Ch
    popad
    popfd
    mov ecx,dword ptr [esp+28h]
    cmp ecx,dword ptr [esi+1A8h]
    jmp dword ptr [g_m83_cont]
}}
static void install_m83_once(void){
    BYTE*exe,*p;DWORD old,tmp,i;static const BYTE sig[10]={0x8B,0x4C,0x24,0x28,0x3B,0x8E,0xA8,0x01,0x00,0x00};
    if(g_m83_inst)return;g_m83_inst=1;if(!pVirtualProtect&&!init_kernel()){append_line("M83 init fail");return;}exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M83 exe missing");return;}
    p=exe+0x26F7CC;for(i=0;i<10;i++)if(p[i]!=sig[i]){append_line("M83 66F7CC mismatch; not installed");return;}
    g_m83_cont=(DWORD)(ULONG_PTR)(p+10);if(!pVirtualProtect(p,10,0x40,&old)){append_line("M83 protect fail");return;}
    p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)m83_conn_compare_wrap-(DWORD)(ULONG_PTR)(p+5);for(i=5;i<10;i++)p[i]=0x90;pVirtualProtect(p,10,old,&tmp);
    append_line("M83 connection-packet nonce comparer installed 66F7CC");
}
static void m83_dump(void){
    DWORD i;char n[16];append_line("=== CONNECTION_PACKET_COMPARE_083_BEGIN ===");append_text("M83 HITS=");u32hex(n,g_m83_hits);append_text(n);append_text(" JOIN_ROWS=");u32hex(n,g_m83_n);append_line(n);
    for(i=0;i<g_m83_n;i++){M83_ROW*r=&g_m83[i];append_text("M83 pid=");u32hex(n,r->pid);append_text(n);append_text(" OBJ=");u32hex(n,r->obj);append_text(n);append_text(" F170=");u32hex(n,r->state170);append_text(n);append_text(" V174=");u32hex(n,r->v174);append_text(n);append_text(" PKTA8=");u32hex(n,r->packet_a8);append_text(n);append_text(" PKTAC=");u32hex(n,r->packet_ac);append_text(n);append_text(" EXPA8=");u32hex(n,r->expect_a8);append_text(n);append_text(" EXPAC=");u32hex(n,r->expect_ac);append_text(n);append_text(" F178=");u32hex(n,r->f178);append_text(n);append_text(" STATE=");u32hex(n,r->state68);append_text(n);append_text(" STATUS=");u32hex(n,r->status80);append_text(n);append_text(" B04=");u32hex(n,r->b04);append_line(n);}
    append_line("=== CONNECTION_PACKET_COMPARE_083_END ===");
}



/* 0.84: trace every entry through the connection-packet state gate at 66F715.
   0.83 proved the state-1 nonce compare executes, but never for the joining
   manager's B04.  This earlier hook records which conduit object the handler
   is actually operating on, its +170 state, and the parsed packet identity
   fields before any state-specific branch.  Diagnostic only; original
   instructions are replayed unchanged. */
typedef struct {
    DWORD pid,obj,state170,v174,p20,p28,p2c,p30,p34,exp1a8,exp1ac,exp1b0,exp1b4,join_mgr,join_b04,role;
} M84_ROW;
#define M84_MAX 128
static M84_ROW g_m84[M84_MAX]; static DWORD g_m84_n=0,g_m84_hits=0,g_m84_inst=0,g_m84_cont=0;
static void m84_cap(void*vp,DWORD p20,DWORD p28,DWORD p2c,DWORD p30,DWORD p34){
    BYTE*o=(BYTE*)vp,*m=(BYTE*)(ULONG_PTR)g_join_mgr;DWORD ca8=0,b04=0;M84_ROW*r;
    g_m84_hits++;
    if(!o||g_m84_n>=M84_MAX)return;
    if(m){ca8=*(DWORD*)(m+0xCA8);if(ca8)b04=*(DWORD*)((BYTE*)(ULONG_PTR)ca8+0xB04);}
    r=&g_m84[g_m84_n++];mem_zero(r,sizeof(*r));
    r->pid=local_instance_tag();r->obj=(DWORD)(ULONG_PTR)o;r->state170=*(DWORD*)(o+0x170);r->v174=*(DWORD*)(o+0x174);
    r->p20=p20;r->p28=p28;r->p2c=p2c;r->p30=p30;r->p34=p34;
    r->exp1a8=*(DWORD*)(o+0x1A8);r->exp1ac=*(DWORD*)(o+0x1AC);r->exp1b0=*(DWORD*)(o+0x1B0);r->exp1b4=*(DWORD*)(o+0x1B4);
    r->join_mgr=g_join_mgr;r->join_b04=b04;r->role=(b04==(DWORD)(ULONG_PTR)o && b04)?1:0;
}
__declspec(naked) static void m84_state_gate_wrap(void){__asm{
    pushfd
    pushad
    /* pushfd + pushad = 24h bytes.  Parsed handler locals retain their
       original offsets plus 24h while the capture frame is active. */
    mov eax,dword ptr [esp+58h] /* original +34 */
    push eax
    mov eax,dword ptr [esp+58h] /* after push: original +30 */
    push eax
    mov eax,dword ptr [esp+58h] /* after 2 pushes: original +2C */
    push eax
    mov eax,dword ptr [esp+58h] /* after 3 pushes: original +28 */
    push eax
    mov eax,dword ptr [esp+54h] /* after 4 pushes: original +20 */
    push eax
    push esi
    call m84_cap
    add esp,18h
    popad
    popfd
    mov eax,dword ptr [esi+170h]
    cmp eax,ebx
    jmp dword ptr [g_m84_cont]
}}
static void install_m84_once(void){
    BYTE*exe,*p;DWORD old,tmp,i;static const BYTE sig[8]={0x8B,0x86,0x70,0x01,0x00,0x00,0x3B,0xC3};
    if(g_m84_inst)return;g_m84_inst=1;if(!pVirtualProtect&&!init_kernel()){append_line("M84 init fail");return;}exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M84 exe missing");return;}
    p=exe+0x26F715;for(i=0;i<8;i++)if(p[i]!=sig[i]){append_line("M84 66F715 mismatch; not installed");return;}
    g_m84_cont=(DWORD)(ULONG_PTR)(p+8);if(!pVirtualProtect(p,8,0x40,&old)){append_line("M84 protect fail");return;}
    p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)m84_state_gate_wrap-(DWORD)(ULONG_PTR)(p+5);for(i=5;i<8;i++)p[i]=0x90;pVirtualProtect(p,8,old,&tmp);
    append_line("M84 connection-packet state-gate tracer installed 66F715");
}
static void m84_dump(void){
    DWORD i;char n[16];append_line("=== CONNECTION_STATE_GATE_084_BEGIN ===");append_text("M84 HITS=");u32hex(n,g_m84_hits);append_text(n);append_text(" ROWS=");u32hex(n,g_m84_n);append_line(n);
    for(i=0;i<g_m84_n;i++){M84_ROW*r=&g_m84[i];append_text("M84 pid=");u32hex(n,r->pid);append_text(n);append_text(" OBJ=");u32hex(n,r->obj);append_text(n);append_text(" ROLE=");u32hex(n,r->role);append_text(n);append_text(" F170=");u32hex(n,r->state170);append_text(n);append_text(" V174=");u32hex(n,r->v174);append_text(n);append_text(" P20=");u32hex(n,r->p20);append_text(n);append_text(" P28=");u32hex(n,r->p28);append_text(n);append_text(" P2C=");u32hex(n,r->p2c);append_text(n);append_text(" P30=");u32hex(n,r->p30);append_text(n);append_text(" P34=");u32hex(n,r->p34);append_text(n);append_text(" E1A8=");u32hex(n,r->exp1a8);append_text(n);append_text(" E1AC=");u32hex(n,r->exp1ac);append_text(n);append_text(" E1B0=");u32hex(n,r->exp1b0);append_text(n);append_text(" E1B4=");u32hex(n,r->exp1b4);append_text(n);append_text(" B04=");u32hex(n,r->join_b04);append_line(n);}
    append_line("=== CONNECTION_STATE_GATE_084_END ===");
}


/* 0.85: trace the parent->B04 conduit association immediately after the
   conduit returned by 667040 has been initialized by 66DBF0.  0.84 proved
   that the joining manager watches B04=00F6F1E8 while successful handshake
   traffic completes on different conduit objects.  This probe records every
   parent object created through the same association path, its owning manager,
   and the resulting B04 identity/state.  Diagnostic only. */
typedef struct {
    DWORD pid,parent,owner,b04,flag1b0,flag1b1,owner_ca8,owner_e00,owner_state,owner_status;
    DWORD f170,v174,e1a8,e1ac,e1b0,e1b4,r154,r158,r15c,r160,join_mgr,join_parent,role;
} M85_ROW;
#define M85_MAX 64
static M85_ROW g_m85[M85_MAX]; static DWORD g_m85_n=0,g_m85_hits=0,g_m85_inst=0,g_m85_cont=0;
static void m85_cap(void*vp){
    BYTE*p=(BYTE*)vp,*o;DWORD b04=0,owner=0,jp=0;M85_ROW*r;
    g_m85_hits++;
    if(!p||g_m85_n>=M85_MAX)return;
    owner=*(DWORD*)(p+0x44);b04=*(DWORD*)(p+0xB04);o=(BYTE*)(ULONG_PTR)owner;
    if(g_join_mgr){BYTE*jm=(BYTE*)(ULONG_PTR)g_join_mgr;DWORD ca8=*(DWORD*)(jm+0xCA8);jp=ca8;}
    r=&g_m85[g_m85_n++];mem_zero(r,sizeof(*r));
    r->pid=local_instance_tag();r->parent=(DWORD)(ULONG_PTR)p;r->owner=owner;r->b04=b04;
    r->flag1b0=*(BYTE*)(p+0x1B0);r->flag1b1=*(BYTE*)(p+0x1B1);r->join_mgr=g_join_mgr;r->join_parent=jp;
    r->role=(jp==(DWORD)(ULONG_PTR)p && jp)?1:0;
    if(o){r->owner_ca8=*(DWORD*)(o+0xCA8);r->owner_e00=*(DWORD*)(o+0xE00);r->owner_state=*(DWORD*)(o+0x68);r->owner_status=*(DWORD*)(o+0x80);}
    if(b04){BYTE*c=(BYTE*)(ULONG_PTR)b04;r->f170=*(DWORD*)(c+0x170);r->v174=*(DWORD*)(c+0x174);r->e1a8=*(DWORD*)(c+0x1A8);r->e1ac=*(DWORD*)(c+0x1AC);r->e1b0=*(DWORD*)(c+0x1B0);r->e1b4=*(DWORD*)(c+0x1B4);r->r154=*(DWORD*)(c+0x154);r->r158=*(DWORD*)(c+0x158);r->r15c=*(DWORD*)(c+0x15C);r->r160=*(DWORD*)(c+0x160);}
}
__declspec(naked) static void m85_assoc_wrap(void){__asm{
    pushfd
    pushad
    push ebp
    call m85_cap
    add esp,4
    popad
    popfd
    cmp byte ptr [ebp+1B1h],bl
    jmp dword ptr [g_m85_cont]
}}
static void install_m85_once(void){
    BYTE*exe,*p;DWORD old,tmp,i;static const BYTE sig[6]={0x38,0x9D,0xB1,0x01,0x00,0x00};
    if(g_m85_inst)return;g_m85_inst=1;if(!pVirtualProtect&&!init_kernel()){append_line("M85 init fail");return;}exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M85 exe missing");return;}
    p=exe+0x25BEFE;for(i=0;i<6;i++)if(p[i]!=sig[i]){append_line("M85 65BEFE mismatch; not installed");return;}
    g_m85_cont=(DWORD)(ULONG_PTR)(p+6);if(!pVirtualProtect(p,6,0x40,&old)){append_line("M85 protect fail");return;}
    p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)m85_assoc_wrap-(DWORD)(ULONG_PTR)(p+5);p[5]=0x90;pVirtualProtect(p,6,old,&tmp);
    append_line("M85 parent-B04 association tracer installed 65BEFE");
}
static void m85_dump(void){
    DWORD i;char n[16];append_line("=== B04_ASSOCIATION_085_BEGIN ===");append_text("M85 HITS=");u32hex(n,g_m85_hits);append_text(n);append_text(" ROWS=");u32hex(n,g_m85_n);append_line(n);
    for(i=0;i<g_m85_n;i++){M85_ROW*r=&g_m85[i];append_text("M85 pid=");u32hex(n,r->pid);append_text(n);append_text(" PARENT=");u32hex(n,r->parent);append_text(n);append_text(" ROLE=");u32hex(n,r->role);append_text(n);append_text(" OWNER=");u32hex(n,r->owner);append_text(n);append_text(" B04=");u32hex(n,r->b04);append_text(n);append_text(" F1B0=");u32hex(n,r->flag1b0);append_text(n);append_text(" F1B1=");u32hex(n,r->flag1b1);append_text(n);append_text(" OCA8=");u32hex(n,r->owner_ca8);append_text(n);append_text(" OE00=");u32hex(n,r->owner_e00);append_text(n);append_text(" OSTATE=");u32hex(n,r->owner_state);append_text(n);append_text(" OSTATUS=");u32hex(n,r->owner_status);append_text(n);append_text(" F170=");u32hex(n,r->f170);append_text(n);append_text(" V174=");u32hex(n,r->v174);append_text(n);append_text(" E1A8=");u32hex(n,r->e1a8);append_text(n);append_text(" E1AC=");u32hex(n,r->e1ac);append_text(n);append_text(" E1B0=");u32hex(n,r->e1b0);append_text(n);append_text(" E1B4=");u32hex(n,r->e1b4);append_text(n);append_text(" R154=");u32hex(n,r->r154);append_text(n);append_text(" R158=");u32hex(n,r->r158);append_text(n);append_text(" R15C=");u32hex(n,r->r15c);append_text(n);append_text(" R160=");u32hex(n,r->r160);append_text(n);append_text(" JPARENT=");u32hex(n,r->join_parent);append_line(n);}
    append_line("=== B04_ASSOCIATION_085_END ===");
}



/* 0.86: trace outgoing serialization of the connectivity handshake object.
   Static call-site 6673F9 pushes the packet object in ESI, moves the conduit
   object in EDI to ECX, then calls 66D1F0 to serialize connectivity state.
   0.85 showed the joining manager owns two complementary conduits: the CA8
   B04 that times out and a sibling B04 that reaches state 2.  This probe
   records every conduit serialized at this exact send path so we can see
   whether the failing B04's nonce pair is ever actually put on the wire.
   Diagnostic only: the original push/mov/call sequence is replayed unchanged. */
typedef struct {
    DWORD pid,obj,packet,f170,v174,f178,e1a8,e1ac,e1b0,e1b4;
    DWORD r154,r158,r15c,r160;
    DWORD owner,parent,flag1b0,flag1b1,role;
} M86_ROW;
#define M86_MAX 128
static M86_ROW g_m86[M86_MAX]; static DWORD g_m86_n=0,g_m86_hits=0,g_m86_inst=0,g_m86_cont=0,g_m86_target=0;
static DWORD g_m90_join_b04=0,g_m90_sibling_b04=0;
static void m86_cap(void*vo,void*vpkt){
    BYTE*o=(BYTE*)vo;DWORD i;M86_ROW*r;
    g_m86_hits++;
    if(!o||g_m86_n>=M86_MAX)return;
    r=&g_m86[g_m86_n++];mem_zero(r,sizeof(*r));
    r->pid=local_instance_tag();r->obj=(DWORD)(ULONG_PTR)o;r->packet=(DWORD)(ULONG_PTR)vpkt;
    r->f170=*(DWORD*)(o+0x170);r->v174=*(DWORD*)(o+0x174);r->f178=*(DWORD*)(o+0x178);
    r->e1a8=*(DWORD*)(o+0x1A8);r->e1ac=*(DWORD*)(o+0x1AC);r->e1b0=*(DWORD*)(o+0x1B0);r->e1b4=*(DWORD*)(o+0x1B4);r->r154=*(DWORD*)(o+0x154);r->r158=*(DWORD*)(o+0x158);r->r15c=*(DWORD*)(o+0x15C);r->r160=*(DWORD*)(o+0x160);
    /* 0.90 correlation fix: classify at capture time while g_join_mgr is still
       live.  The old dump-time CA8 lookup ran after teardown, so JOIN_B04 was
       often zero even though M85 had already recorded both join conduits. */
    for(i=0;i<g_m85_n;i++)if(g_m85[i].b04==(DWORD)(ULONG_PTR)o){
        r->owner=g_m85[i].owner;r->parent=g_m85[i].parent;r->flag1b0=g_m85[i].flag1b0;r->flag1b1=g_m85[i].flag1b1;
        if(g_join_mgr && g_m85[i].owner==g_join_mgr){
            if(g_m85[i].flag1b1 && !g_m85[i].flag1b0){r->role=1;g_m90_join_b04=r->obj;g_m91_nonce_obj=r->obj;g_m91_nonce1=r->e1a8;g_m91_nonce2=r->e1ac;}
            else if(g_m85[i].flag1b0 && !g_m85[i].flag1b1){r->role=2;g_m90_sibling_b04=r->obj;}
            else r->role=3;
        }
        break;
    }
}
__declspec(naked) static void m86_serialize_wrap(void){__asm{
    pushfd
    pushad
    push esi
    push edi
    call m86_cap
    add esp,8
    popad
    popfd
    push esi
    mov ecx,edi
    call dword ptr [g_m86_target]
    jmp dword ptr [g_m86_cont]
}}
static void install_m86_once(void){
    BYTE*exe,*p;DWORD old,tmp,i;static const BYTE sig[8]={0x56,0x8B,0xCF,0xE8,0xEF,0x5D,0x00,0x00};
    if(g_m86_inst)return;g_m86_inst=1;if(!pVirtualProtect&&!init_kernel()){append_line("M86 init fail");return;}exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M86 exe missing");return;}
    p=exe+0x2673F9;for(i=0;i<8;i++)if(p[i]!=sig[i]){append_line("M86 6673F9 mismatch; not installed");return;}
    g_m86_target=(DWORD)(ULONG_PTR)(exe+0x26D1F0);g_m86_cont=(DWORD)(ULONG_PTR)(p+8);
    if(!pVirtualProtect(p,8,0x40,&old)){append_line("M86 protect fail");return;}
    p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)m86_serialize_wrap-(DWORD)(ULONG_PTR)(p+5);for(i=5;i<8;i++)p[i]=0x90;pVirtualProtect(p,8,old,&tmp);
    append_line("M90 outgoing connectivity correlation fix active 6673F9"); append_line("M91 wire nonce scanner active in XWSASendTo");
}
static void m86_dump(void){
    DWORD i;char n[16];
    append_line("=== OUTGOING_CONNECTIVITY_CORRELATION_090_BEGIN ===");
    append_text("M90 HITS=");u32hex(n,g_m86_hits);append_text(n);append_text(" ROWS=");u32hex(n,g_m86_n);append_text(n);
    append_text(" JOIN_MGR=");u32hex(n,g_join_mgr);append_text(n);append_text(" JOIN_B04=");u32hex(n,g_m90_join_b04);append_text(n);
    append_text(" SIBLING_B04=");u32hex(n,g_m90_sibling_b04);append_line(n);
    for(i=0;i<g_m86_n;i++){M86_ROW*r=&g_m86[i];
        append_text("M90 pid=");u32hex(n,r->pid);append_text(n);append_text(" OBJ=");u32hex(n,r->obj);append_text(n);append_text(" ROLE=");u32hex(n,r->role);append_text(n);append_text(" PACKET=");u32hex(n,r->packet);append_text(n);append_text(" OWNER=");u32hex(n,r->owner);append_text(n);append_text(" PARENT=");u32hex(n,r->parent);append_text(n);append_text(" F1B0=");u32hex(n,r->flag1b0);append_text(n);append_text(" F1B1=");u32hex(n,r->flag1b1);append_text(n);append_text(" F170=");u32hex(n,r->f170);append_text(n);append_text(" V174=");u32hex(n,r->v174);append_text(n);append_text(" F178=");u32hex(n,r->f178);append_text(n);append_text(" E1A8=");u32hex(n,r->e1a8);append_text(n);append_text(" E1AC=");u32hex(n,r->e1ac);append_text(n);append_text(" E1B0=");u32hex(n,r->e1b0);append_text(n);append_text(" E1B4=");u32hex(n,r->e1b4);append_text(n);append_text(" R154=");u32hex(n,r->r154);append_text(n);append_text(" R158=");u32hex(n,r->r158);append_text(n);append_text(" R15C=");u32hex(n,r->r15c);append_text(n);append_text(" R160=");u32hex(n,r->r160);append_line(n);
    }
    append_line("=== OUTGOING_CONNECTIVITY_CORRELATION_090_END ===");
}

/* ----- 0.47 state-4 waiter / host readiness gate probe ----- */

/* 0.75: compare the legitimate host/local state6->7 initialization with the
   injected joining-manager state4->7 transition.  This is diagnostic only. */
typedef struct {
    DWORD pid,kind,mgr,state68,status80,af8,a9c,e28,e20,e24,t70,t74;
    DWORD adc0,adc4,ae4,ae6,aea,aee,af2,af6;
    DWORD e00,e04,e08,e0c,e10,e14,e18,e1c,e28_28,e28_2c,e28_30,e28_34;
} M75_ROW;
#define M75_MAX 16
static M75_ROW g_m75[M75_MAX];
static DWORD g_m75_n=0,g_m75_inst=0,g_m75_cont=0;
static void m75_cap(DWORD kind,void*vp){
    BYTE*m=(BYTE*)vp; BYTE*e; M75_ROW*r;
    if(!m || g_m75_n>=M75_MAX)return;
    r=&g_m75[g_m75_n++]; mem_zero(r,sizeof(*r));
    r->pid=local_instance_tag(); r->kind=kind; r->mgr=(DWORD)m;
    r->state68=*(DWORD*)(m+0x68); r->status80=*(DWORD*)(m+0x80);
    r->af8=(DWORD)*(BYTE*)(m+0xAF8); r->a9c=(DWORD)*(BYTE*)(m+0xA9C);
    r->t70=*(DWORD*)(m+0x70); r->t74=*(DWORD*)(m+0x74);
    r->adc0=*(DWORD*)(m+0xADC); r->adc4=*(DWORD*)(m+0xAE0);
    r->ae4=(DWORD)*(WORD*)(m+0xAE4); r->ae6=*(DWORD*)(m+0xAE6); r->aea=*(DWORD*)(m+0xAEA);
    r->aee=*(DWORD*)(m+0xAEE); r->af2=*(DWORD*)(m+0xAF2); r->af6=(DWORD)*(WORD*)(m+0xAF6);
    r->e28=*(DWORD*)(m+0xE28); e=(BYTE*)(ULONG_PTR)r->e28;
    if(e){
        r->e00=*(DWORD*)(e+0x00); r->e04=*(DWORD*)(e+0x04); r->e08=*(DWORD*)(e+0x08); r->e0c=*(DWORD*)(e+0x0C);
        r->e10=*(DWORD*)(e+0x10); r->e14=*(DWORD*)(e+0x14); r->e18=*(DWORD*)(e+0x18); r->e1c=*(DWORD*)(e+0x1C);
        r->e20=*(DWORD*)(e+0x20); r->e24=*(DWORD*)(e+0x24); r->e28_28=*(DWORD*)(e+0x28); r->e28_2c=*(DWORD*)(e+0x2C);
        r->e28_30=*(DWORD*)(e+0x30); r->e28_34=*(DWORD*)(e+0x34);
    }else{r->e20=r->e24=0xFFFFFFFF;}
}
__declspec(naked) static void m75_host_state7_wrap(void){
    __asm{
        /* replay the three overwritten stores first so the snapshot is post-init */
        mov dword ptr [esi+70h],ecx
        mov dword ptr [esi+74h],edx
        mov dword ptr [esi+68h],ebp
        pushfd
        pushad
        push esi
        push 1
        call m75_cap
        add esp,8
        popad
        popfd
        jmp dword ptr [g_m75_cont]
    }
}
static void install_m75_once(void){BYTE*exe,*p;DWORD old,tmp;if(g_m75_inst)return;g_m75_inst=1;if(!pVirtualProtect&&!init_kernel()){append_line("M75 init fail");return;}exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M75 exe missing");return;}p=exe+0x251A52;
    if(!(p[0]==0x89&&p[1]==0x4E&&p[2]==0x70&&p[3]==0x89&&p[4]==0x56&&p[5]==0x74&&p[6]==0x89&&p[7]==0x6E&&p[8]==0x68)){append_line("M75 651A52 mismatch; not installed");return;}
    g_m75_cont=(DWORD)(p+9); if(!pVirtualProtect(p,9,0x40,&old)){append_line("M75 protect fail");return;} p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)m75_host_state7_wrap-(DWORD)(p+5);p[5]=p[6]=p[7]=p[8]=0x90;pVirtualProtect(p,9,old,&tmp);append_line("M75 state6-vs-state4 init comparer installed 651A52 + existing 6521FF");}
static void m75_dump(void){DWORD i;char n[16];append_line("=== STATE67_INIT_COMPARE_075_BEGIN ===");append_text("M75 HITS=");u32hex(n,g_m75_n);append_line(n);for(i=0;i<g_m75_n;i++){M75_ROW*r=&g_m75[i];append_text("M75 pid=");u32hex(n,r->pid);append_text(n);append_text(" kind=");u32hex(n,r->kind);append_text(n);append_text(" mgr=");u32hex(n,r->mgr);append_text(n);append_text(" state=");u32hex(n,r->state68);append_text(n);append_text(" status=");u32hex(n,r->status80);append_text(n);append_text(" AF8=");u32hex(n,r->af8);append_text(n);append_text(" A9C=");u32hex(n,r->a9c);append_text(n);append_text(" T70=");u32hex(n,r->t70);append_text(n);append_text(" T74=");u32hex(n,r->t74);append_text(n);append_text(" E28=");u32hex(n,r->e28);append_text(n);append_text(" E20=");u32hex(n,r->e20);append_text(n);append_text(" E24=");u32hex(n,r->e24);append_line(n);
        append_text("M75DATA kind=");u32hex(n,r->kind);append_text(n);append_text(" ADC=");u32hex(n,r->adc0);append_text(n);append_text(" AE0=");u32hex(n,r->adc4);append_text(n);append_text(" AE4=");u32hex(n,r->ae4);append_text(n);append_text(" AE6=");u32hex(n,r->ae6);append_text(n);append_text(" AEA=");u32hex(n,r->aea);append_text(n);append_text(" AEE=");u32hex(n,r->aee);append_text(n);append_text(" AF2=");u32hex(n,r->af2);append_text(n);append_text(" AF6=");u32hex(n,r->af6);append_line(n);
        append_text("M75E28 kind=");u32hex(n,r->kind);append_text(n);append_text(" 00=");u32hex(n,r->e00);append_text(n);append_text(" 04=");u32hex(n,r->e04);append_text(n);append_text(" 08=");u32hex(n,r->e08);append_text(n);append_text(" 0C=");u32hex(n,r->e0c);append_text(n);append_text(" 10=");u32hex(n,r->e10);append_text(n);append_text(" 14=");u32hex(n,r->e14);append_text(n);append_text(" 18=");u32hex(n,r->e18);append_text(n);append_text(" 1C=");u32hex(n,r->e1c);append_text(n);append_text(" 28=");u32hex(n,r->e28_28);append_text(n);append_text(" 2C=");u32hex(n,r->e28_2c);append_text(n);append_text(" 30=");u32hex(n,r->e28_30);append_text(n);append_text(" 34=");u32hex(n,r->e28_34);append_line(n);
    }append_line("=== STATE67_INIT_COMPARE_075_END ===");}

typedef struct {
    DWORD pid,site,mgr,state68,status80,f60,af8,e04,e28,e20,e24,ca8,b04,v174;
} M48_ROW;
#define M48_MAX 64
static M48_ROW g_m48[M48_MAX];
static DWORD g_m48_n=0,g_m48_inst=0,g_m48_cont1=0,g_m48_cont2=0;
static DWORD g_m48_hits1=0,g_m48_hits2=0;
static DWORD g_m49_injects=0;
static M48_ROW g_m48_last1,g_m48_last2;
static DWORD g_m48_have1=0,g_m48_have2=0;

static int m48_same(const M48_ROW*a,const M48_ROW*b){
    return a->state68==b->state68 && a->status80==b->status80 && a->f60==b->f60 &&
           a->af8==b->af8 && a->e04==b->e04 && a->e28==b->e28 && a->e20==b->e20 &&
           a->e24==b->e24 && a->ca8==b->ca8 && a->b04==b->b04 && a->v174==b->v174;
}
static void m48_cap(DWORD site,void*vp){
    BYTE*m=(BYTE*)vp; M48_ROW t,*last; DWORD*have; DWORD e28=0,ca8=0,b04=0;
    if(!m)return;
    if(site==1)g_m48_hits1++; else g_m48_hits2++;
    t.pid=local_instance_tag(); t.site=site; t.mgr=(DWORD)m;
    t.state68=*(DWORD*)(m+0x68); t.status80=*(DWORD*)(m+0x80);
    t.f60=*(DWORD*)(m+0xF60); t.af8=(DWORD)*(BYTE*)(m+0xAF8); t.e04=(DWORD)*(BYTE*)(m+0xE04);
    e28=*(DWORD*)(m+0xE28); t.e28=e28;
    if(e28){ t.e20=*(DWORD*)(e28+0x20); t.e24=*(DWORD*)(e28+0x24); }
    else { t.e20=0xFFFFFFFF; t.e24=0xFFFFFFFF; }
    ca8=*(DWORD*)(m+0xCA8); t.ca8=ca8;
    if(ca8){ b04=*(DWORD*)(ca8+0xB04); t.b04=b04; } else { t.b04=0; }
    if(b04)t.v174=*(DWORD*)(b04+0x174); else t.v174=0xFFFFFFFF;
    last=(site==1)?&g_m48_last1:&g_m48_last2; have=(site==1)?&g_m48_have1:&g_m48_have2;
    if(*have && m48_same(&t,last))return;
    *last=t; *have=1;
    if(g_m48_n<M48_MAX)g_m48[g_m48_n++]=t;
}

/* 0.60 diagnostic/behavior test: inject the missing E28 clock while the peer is still
   in its non-error state. Static analysis of 0x641E50 plus 0.56-0.59 traces showed
   B04+0x174 == 0x10 causes the event-9 completion path to tear down the transient
   join manager. 0.49 reached the lobby because it advanced before that value appeared. */
static void m49_inject_clock(void*vp){
    BYTE*m=(BYTE*)vp; DWORD e28,ca8,b04;
    if(!m)return;
    if(*(DWORD*)(m+0x68)!=4 || *(DWORD*)(m+0x80)!=6)return;
    ca8=*(DWORD*)(m+0xCA8); if(!ca8)return;
    b04=*(DWORD*)(ca8+0xB04); if(!b04)return;
    if(*(DWORD*)(b04+0x174)!=0x00000000UL)return;
    e28=*(DWORD*)(m+0xE28); if(!e28)return;
    if(*(DWORD*)(e28+0x20)==0 && *(DWORD*)(e28+0x24)==0x80000000UL){
        *(DWORD*)(e28+0x20)=0x3E8;
        *(DWORD*)(e28+0x24)=0;
        g_m49_injects++;
    }
}

/* 652119: mov eax,[esi+0E28h] (6 bytes), reached only after state68==4 */
__declspec(naked) static void m48_state4_waiter(void){
    __asm{
        pushfd
        pushad
        push esi
        push 1
        call m48_cap
        add esp,8
        push esi
        call m49_inject_clock
        add esp,4
        popad
        popfd
        mov eax,dword ptr [esi+0E28h]
        jmp dword ptr [g_m48_cont1]
    }
}
/* 652574: cmp byte ptr [esi+0E04h],0 (7 bytes), reached only while state68==7 */
__declspec(naked) static void m48_state7_ready(void){
    __asm{
        pushfd
        pushad
        push esi
        push 2
        call m48_cap
        add esp,8
        popad
        popfd
        cmp byte ptr [esi+0E04h],0
        jmp dword ptr [g_m48_cont2]
    }
}
static void install_m48_once(void){
    BYTE*exe,*p1,*p2; DWORD old,tmp;
    if(g_m48_inst)return; g_m48_inst=1;
    if(!pVirtualProtect && !init_kernel()){append_line("M48 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe"); if(!exe){append_line("M48 exe missing");return;}
    p1=exe+0x252119; /* VA 652119 */
    p2=exe+0x252574; /* VA 652574 */
    if(!(p1[0]==0x8B&&p1[1]==0x86&&*(DWORD*)(p1+2)==0x00000E28)){
        append_line("M48 state4 mismatch; not installed");return;
    }
    if(!(p2[0]==0x80&&p2[1]==0xBE&&*(DWORD*)(p2+2)==0x00000E04&&p2[6]==0x00)){
        append_line("M48 state7 mismatch; not installed");return;
    }
    g_m48_cont1=(DWORD)(p1+6); g_m48_cont2=(DWORD)(p2+7);
    if(!pVirtualProtect(p1,6,0x40,&old)){append_line("M48 protect1 fail");return;}
    p1[0]=0xE9; *(DWORD*)(p1+1)=(DWORD)m48_state4_waiter-(DWORD)(p1+5); p1[5]=0x90;
    pVirtualProtect(p1,6,old,&tmp);
    if(!pVirtualProtect(p2,7,0x40,&old)){append_line("M48 protect2 fail");return;}
    p2[0]=0xE9; *(DWORD*)(p2+1)=(DWORD)m48_state7_ready-(DWORD)(p2+5); p2[5]=0x90; p2[6]=0x90;
    pVirtualProtect(p2,7,old,&tmp);
    append_line("M78 078 installed watchdog lifecycle tracer");
}
static void m48_dump(void){
    DWORD i; char n[16];
    append_line("=== STATE4_CLOCK_INJECT_051_BEGIN ===");
    append_text("M51 CLOCK_INJECTIONS=");u32hex(n,g_m49_injects);append_line(n);
    append_text("M48 COUNTS state4_hits=");u32hex(n,g_m48_hits1);append_text(n);
    append_text(" state7_hits=");u32hex(n,g_m48_hits2);append_line(n);
    for(i=0;i<g_m48_n;i++){M48_ROW*r=&g_m48[i];
        append_text("M48 pid=");u32hex(n,r->pid);append_text(n);
        append_text(" site=");u32hex(n,r->site);append_text(n);
        append_text(" mgr=");u32hex(n,r->mgr);append_text(n);
        append_text(" state68=");u32hex(n,r->state68);append_text(n);
        append_text(" status80=");u32hex(n,r->status80);append_text(n);
        append_text(" F60=");u32hex(n,r->f60);append_text(n);
        append_text(" AF8=");u32hex(n,r->af8);append_text(n);
        append_text(" E04=");u32hex(n,r->e04);append_text(n);
        append_text(" E28=");u32hex(n,r->e28);append_text(n);
        append_text(" E20=");u32hex(n,r->e20);append_text(n);
        append_text(" E24=");u32hex(n,r->e24);append_text(n);
        append_text(" CA8=");u32hex(n,r->ca8);append_text(n);
        append_text(" B04=");u32hex(n,r->b04);append_text(n);
        append_text(" V174=");u32hex(n,r->v174);append_line(n);
    }
    append_line("=== STATE4_CLOCK_INJECT_051_END ===");
}



/* ----- 0.53 exact joining-manager state4->state7 transition probes -----
   0.52 used convergence/branch addresses which are also reached by the state4 wait path.
   0.53 hooks the unique instruction at 6521FF: mov [esi+68],7.
   Sites: 1=immediately before assignment, 2=immediately after assignment,
          3=after vtable+40 callback at 652208 (only if state is 7),
          4=at 6522C7 after event-9 path/skip (unfiltered in 0.56).
   Captures only the manager learned from the join-response handler and only after
   the delayed clock injection has fired. */
typedef struct {
    DWORD pid,site,mgr,state68,status80,f60,af8,e04,e28,e20,e24,ca8,b04,v174;
    DWORD t700,t704,t708,t710,t714;
} M53_ROW;
#define M53_MAX 32
static M53_ROW g_m53[M53_MAX];
static DWORD g_m53_n=0,g_m53_inst=0,g_m53_c0=0,g_m53_c1=0,g_m53_c2=0;
static void m53_cap(DWORD site,void*vp){
    BYTE*m=(BYTE*)vp; DWORD e28=0,ca8=0,b04=0; M53_ROW*r;
    if(!m || (DWORD)m!=g_join_mgr || !g_m49_injects || g_m53_n>=M53_MAX)return;
    if(site==3 && *(DWORD*)(m+0x68)!=7)return;
    r=&g_m53[g_m53_n++]; mem_zero(r,sizeof(*r));
    r->pid=local_instance_tag(); r->site=site; r->mgr=(DWORD)m;
    r->state68=*(DWORD*)(m+0x68); r->status80=*(DWORD*)(m+0x80);
    r->f60=*(DWORD*)(m+0xF60); r->af8=(DWORD)*(BYTE*)(m+0xAF8); r->e04=(DWORD)*(BYTE*)(m+0xE04);
    e28=*(DWORD*)(m+0xE28); r->e28=e28;
    if(e28){r->e20=*(DWORD*)(e28+0x20);r->e24=*(DWORD*)(e28+0x24);}else{r->e20=r->e24=0xFFFFFFFF;}
    ca8=*(DWORD*)(m+0xCA8); r->ca8=ca8;
    if(ca8)b04=*(DWORD*)(ca8+0xB04); r->b04=b04;
    r->v174=b04?*(DWORD*)(b04+0x174):0xFFFFFFFF;
    r->t700=*(DWORD*)(m+0x700); r->t704=*(DWORD*)(m+0x704); r->t708=*(DWORD*)(m+0x708);
    r->t710=*(DWORD*)(m+0x710); r->t714=*(DWORD*)(m+0x714);
}
/* Replace the unique 7-byte `mov dword ptr [esi+68h],7`. */
__declspec(naked) static void m53_state7_assignment(void){
    __asm{
        pushfd
        pushad
        push esi
        push 1
        call m53_cap
        add esp,8
        popad
        popfd
        mov dword ptr [esi+68h],7
        pushfd
        pushad
        push esi
        push 2
        call m75_cap
        add esp,8
        popad
        popfd
        pushfd
        pushad
        push esi
        push 2
        call m53_cap
        add esp,8
        popad
        popfd
        jmp dword ptr [g_m53_c0]
    }
}
/* 652208 is a convergence point, so record it only when the join manager is already state7. */
__declspec(naked) static void m53_after_state7_callback(void){
    __asm{
        pushfd
        pushad
        push esi
        push 3
        call m53_cap
        add esp,8
        popad
        popfd
        mov ecx,dword ptr [esi+0CA8h]
        jmp dword ptr [g_m53_c1]
    }
}
__declspec(naked) static void m53_after_event9_or_skip(void){
    __asm{
        pushfd
        pushad
        push esi
        push 4
        call m53_cap
        add esp,8
        popad
        popfd
        mov edi,7
        cmp dword ptr [esi+68h],edi
        jmp dword ptr [g_m53_c2]
    }
}
static void install_m53_once(void){
    BYTE*exe,*p0,*p1,*p2; DWORD old,tmp;
    if(g_m53_inst)return; g_m53_inst=1;
    if(!pVirtualProtect && !init_kernel()){append_line("M53 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe"); if(!exe){append_line("M53 exe missing");return;}
    p0=exe+0x2521FF; p1=exe+0x252208; p2=exe+0x2522C7;
    if(!(p0[0]==0xC7&&p0[1]==0x46&&p0[2]==0x68&&*(DWORD*)(p0+3)==7)){append_line("M53 6521FF mismatch; not installed");return;}
    if(!(p1[0]==0x8B&&p1[1]==0x8E&&*(DWORD*)(p1+2)==0x00000CA8)){append_line("M53 652208 mismatch; not installed");return;}
    if(!(p2[0]==0xBF&&*(DWORD*)(p2+1)==7&&p2[5]==0x39&&p2[6]==0x7E&&p2[7]==0x68)){append_line("M53 6522C7 mismatch; not installed");return;}
    g_m53_c0=(DWORD)(p0+7); g_m53_c1=(DWORD)(p1+6); g_m53_c2=(DWORD)(p2+8);
    if(!pVirtualProtect(p0,7,0x40,&old)){append_line("M53 protect0 fail");return;}
    p0[0]=0xE9; *(DWORD*)(p0+1)=(DWORD)m53_state7_assignment-(DWORD)(p0+5); p0[5]=p0[6]=0x90; pVirtualProtect(p0,7,old,&tmp);
    if(!pVirtualProtect(p1,6,0x40,&old)){append_line("M53 protect1 fail");return;}
    p1[0]=0xE9; *(DWORD*)(p1+1)=(DWORD)m53_after_state7_callback-(DWORD)(p1+5); p1[5]=0x90; pVirtualProtect(p1,6,old,&tmp);
    if(!pVirtualProtect(p2,8,0x40,&old)){append_line("M53 protect2 fail");return;}
    p2[0]=0xE9; *(DWORD*)(p2+1)=(DWORD)m53_after_event9_or_skip-(DWORD)(p2+5); p2[5]=p2[6]=p2[7]=0x90; pVirtualProtect(p2,8,old,&tmp);
    append_line("M53 exact join transition probes installed 6521FF 652208 6522C7");
}
static void m53_dump(void){
    DWORD i; char n[16];
    append_line("=== JOIN_TRANSITION_053_BEGIN ===");
    append_text("M53 JOIN_MGR=");u32hex(n,g_join_mgr);append_text(n);
    append_text(" CLOCK_INJECTIONS=");u32hex(n,g_m49_injects);append_line(n);
    for(i=0;i<g_m53_n;i++){M53_ROW*r=&g_m53[i];
        append_text("M53 pid=");u32hex(n,r->pid);append_text(n);
        append_text(" site=");u32hex(n,r->site);append_text(n);
        append_text(" mgr=");u32hex(n,r->mgr);append_text(n);
        append_text(" state68=");u32hex(n,r->state68);append_text(n);
        append_text(" status80=");u32hex(n,r->status80);append_text(n);
        append_text(" F60=");u32hex(n,r->f60);append_text(n);
        append_text(" AF8=");u32hex(n,r->af8);append_text(n);
        append_text(" E04=");u32hex(n,r->e04);append_text(n);
        append_text(" E20=");u32hex(n,r->e20);append_text(n);
        append_text(" E24=");u32hex(n,r->e24);append_text(n);
        append_text(" V174=");u32hex(n,r->v174);append_text(n);
        append_text(" T700=");u32hex(n,r->t700);append_text(n);
        append_text(" T704=");u32hex(n,r->t704);append_text(n);
        append_text(" T708=");u32hex(n,r->t708);append_text(n);
        append_text(" T710=");u32hex(n,r->t710);append_text(n);
        append_text(" T714=");u32hex(n,r->t714);append_line(n);
    }
    append_line("=== JOIN_TRANSITION_053_END ===");
}




/* ----- 1.96 status6 branch snapshot -----
   Diagnostic-only extension of the proven M55 site-1 hook.  When the exact
   64E46C status=6 writer fires, capture the untouched CPU context, top of the
   original stack, manager/result-block fields, and a pristine byte snapshot
   around the writer taken before M55 patches the code.  This lets us recover
   the actual predecessor branch without guessing at transport behavior. */
typedef struct {
    DWORD hit,pid;
    DWORD edi,esi,ebp,esp0,ebx,edx,ecx,eax,eflags;
    DWORD stack[24];
    DWORD mgr_state68,mgr_status80,mgr_f60,mgr_ca8,mgr_e28,mgr_af8,mgr_e04;
    DWORD e28_dw[16];
    DWORD b04,b04_f170,b04_v174,b04_e1a8,b04_e1ac,b04_e1b0,b04_e1b4;
} M196_CTX;
static M196_CTX g_m196;
static BYTE g_m196_code[0x100];
static DWORD g_m196_code_base=0x0064E400UL;
static DWORD g_m196_code_valid=0;

static void m196_snapshot_code(BYTE*exe){
    DWORD i;
    if(!exe)return;
    for(i=0;i<sizeof(g_m196_code);i++)g_m196_code[i]=exe[0x24E400+i];
    g_m196_code_valid=1;
}
static void m196_cap_ctx(DWORD*saved){
    DWORD i,*stk; BYTE*m; DWORD ca8=0,b04=0,e28=0; char n[16];
    if(g_m196.hit || !saved)return;
    mem_zero(&g_m196,sizeof(g_m196));
    g_m196.hit=1; g_m196.pid=local_instance_tag();
    /* pushfd; pushad layout: edi,esi,ebp,orig_esp,ebx,edx,ecx,eax,eflags */
    g_m196.edi=saved[0]; g_m196.esi=saved[1]; g_m196.ebp=saved[2]; g_m196.esp0=saved[3];
    g_m196.ebx=saved[4]; g_m196.edx=saved[5]; g_m196.ecx=saved[6]; g_m196.eax=saved[7];
    g_m196.eflags=saved[8];
    stk=(DWORD*)(ULONG_PTR)g_m196.esp0;
    if(stk)for(i=0;i<24;i++)g_m196.stack[i]=stk[i];
    m=(BYTE*)(ULONG_PTR)g_m196.esi;
    if(m){
        g_m196.mgr_state68=*(DWORD*)(m+0x68); g_m196.mgr_status80=*(DWORD*)(m+0x80);
        g_m196.mgr_f60=*(DWORD*)(m+0xF60); g_m196.mgr_af8=(DWORD)*(BYTE*)(m+0xAF8);
        g_m196.mgr_e04=(DWORD)*(BYTE*)(m+0xE04); ca8=*(DWORD*)(m+0xCA8); e28=*(DWORD*)(m+0xE28);
        g_m196.mgr_ca8=ca8; g_m196.mgr_e28=e28;
        if(e28)for(i=0;i<16;i++)g_m196.e28_dw[i]=((DWORD*)(ULONG_PTR)e28)[i];
        if(ca8)b04=*(DWORD*)(ULONG_PTR)(ca8+0xB04); g_m196.b04=b04;
        if(b04){
            g_m196.b04_f170=*(DWORD*)(ULONG_PTR)(b04+0x170);
            g_m196.b04_v174=*(DWORD*)(ULONG_PTR)(b04+0x174);
            g_m196.b04_e1a8=*(DWORD*)(ULONG_PTR)(b04+0x1A8);
            g_m196.b04_e1ac=*(DWORD*)(ULONG_PTR)(b04+0x1AC);
            g_m196.b04_e1b0=*(DWORD*)(ULONG_PTR)(b04+0x1B0);
            g_m196.b04_e1b4=*(DWORD*)(ULONG_PTR)(b04+0x1B4);
        }
    }
    append_text("M196 STATUS6_CTX eax=");u32hex(n,g_m196.eax);append_text(n);
    append_text(" ecx=");u32hex(n,g_m196.ecx);append_text(n);
    append_text(" edx=");u32hex(n,g_m196.edx);append_text(n);
    append_text(" ebx=");u32hex(n,g_m196.ebx);append_text(n);
    append_text(" esi=");u32hex(n,g_m196.esi);append_text(n);
    append_text(" edi=");u32hex(n,g_m196.edi);append_text(n);
    append_text(" ebp=");u32hex(n,g_m196.ebp);append_text(n);
    append_text(" esp=");u32hex(n,g_m196.esp0);append_text(n);
    append_text(" eflags=");u32hex(n,g_m196.eflags);append_line(n);
}
static void m196_dump(void){
    DWORD i,j; char n[16],hx[3]; static const char*hex="0123456789ABCDEF";
    append_line("=== STATUS6_BRANCH_SNAPSHOT_196_BEGIN ===");
    append_text("M196 HIT=");u32hex(n,g_m196.hit);append_text(n);append_text(" PID=");u32hex(n,g_m196.pid);append_line(n);
    if(g_m196.hit){
        append_text("M196 REG EAX=");u32hex(n,g_m196.eax);append_text(n);append_text(" ECX=");u32hex(n,g_m196.ecx);append_text(n);
        append_text(" EDX=");u32hex(n,g_m196.edx);append_text(n);append_text(" EBX=");u32hex(n,g_m196.ebx);append_text(n);
        append_text(" ESI=");u32hex(n,g_m196.esi);append_text(n);append_text(" EDI=");u32hex(n,g_m196.edi);append_text(n);
        append_text(" EBP=");u32hex(n,g_m196.ebp);append_text(n);append_text(" ESP=");u32hex(n,g_m196.esp0);append_text(n);
        append_text(" EFLAGS=");u32hex(n,g_m196.eflags);append_line(n);
        append_text("M196 MGR state68=");u32hex(n,g_m196.mgr_state68);append_text(n);append_text(" status80=");u32hex(n,g_m196.mgr_status80);append_text(n);
        append_text(" F60=");u32hex(n,g_m196.mgr_f60);append_text(n);append_text(" AF8=");u32hex(n,g_m196.mgr_af8);append_text(n);
        append_text(" E04=");u32hex(n,g_m196.mgr_e04);append_text(n);append_text(" CA8=");u32hex(n,g_m196.mgr_ca8);append_text(n);
        append_text(" E28=");u32hex(n,g_m196.mgr_e28);append_line(n);
        append_text("M196 B04=");u32hex(n,g_m196.b04);append_text(n);append_text(" F170=");u32hex(n,g_m196.b04_f170);append_text(n);
        append_text(" V174=");u32hex(n,g_m196.b04_v174);append_text(n);append_text(" E1A8=");u32hex(n,g_m196.b04_e1a8);append_text(n);
        append_text(" E1AC=");u32hex(n,g_m196.b04_e1ac);append_text(n);append_text(" E1B0=");u32hex(n,g_m196.b04_e1b0);append_text(n);
        append_text(" E1B4=");u32hex(n,g_m196.b04_e1b4);append_line(n);
        for(i=0;i<24;i+=8){
            append_text("M196 STACK ");u32hex(n,i*4);append_text(n);append_text(":");
            for(j=0;j<8;j++){append_text(" ");u32hex(n,g_m196.stack[i+j]);append_text(n);} append_line("");
        }
        for(i=0;i<16;i+=8){
            append_text("M196 E28 ");u32hex(n,i*4);append_text(n);append_text(":");
            for(j=0;j<8;j++){append_text(" ");u32hex(n,g_m196.e28_dw[i+j]);append_text(n);} append_line("");
        }
    }
    append_text("M196 CODE_BASE=");u32hex(n,g_m196_code_base);append_text(n);append_text(" VALID=");u32hex(n,g_m196_code_valid);append_line(n);
    if(g_m196_code_valid){
        hx[2]=0;
        for(i=0;i<sizeof(g_m196_code);i+=16){
            append_text("M196 CODE ");u32hex(n,g_m196_code_base+i);append_text(n);append_text(": ");
            for(j=0;j<16;j++){BYTE b=g_m196_code[i+j];hx[0]=hex[(b>>4)&15];hx[1]=hex[b&15];append_text(hx);if(j!=15)append_text(" ");} append_line("");
        }
    }
    append_line("=== STATUS6_BRANCH_SNAPSHOT_196_END ===");
}

/* ----- 0.55 status80 writer tracer -----
   Trace every direct write to manager+0x80 in the join-result dispatcher
   at 64E46C..64E7F2.  This is the same field logged as status80 by M46/M53.
   Sites:
     1 = 64E46C -> 6
     2 = 64E5A9 -> 2
     3 = 64E5C0 -> EBP (normally 0)
     4 = 64E5DE -> EBP (normally 0)
     5 = 64E690 -> 7
     6 = 64E742 -> 8
     7 = 64E7F2 -> 5
   Diagnostic only: no status value is changed beyond replaying the original
   instruction. */
typedef struct {
    DWORD pid,site,mgr,is_join,state68,old_status,new_status,af8,e04,f60,ca8,b04,v174,e28,e20,e24;
} M55_ROW;
#define M55_MAX 128
static M55_ROW g_m55[M55_MAX];
static DWORD g_m55_n=0,g_m55_inst=0;
static DWORD g_m55_c1=0,g_m55_c2=0,g_m55_c3=0,g_m55_c4=0,g_m55_c5=0,g_m55_c6=0,g_m55_c7=0;
static void m55_cap(DWORD site,void*vp,DWORD newv){
    BYTE*m=(BYTE*)vp; DWORD ca8=0,b04=0,e28=0; M55_ROW*r;
    if(!m || g_m55_n>=M55_MAX)return;
    r=&g_m55[g_m55_n++]; mem_zero(r,sizeof(*r));
    r->pid=local_instance_tag(); r->site=site; r->mgr=(DWORD)m; r->is_join=((DWORD)m==g_join_mgr);
    r->state68=*(DWORD*)(m+0x68); r->old_status=*(DWORD*)(m+0x80); r->new_status=newv;
    r->af8=(DWORD)*(BYTE*)(m+0xAF8); r->e04=(DWORD)*(BYTE*)(m+0xE04); r->f60=*(DWORD*)(m+0xF60);
    ca8=*(DWORD*)(m+0xCA8); r->ca8=ca8;
    if(ca8)b04=*(DWORD*)(ca8+0xB04); r->b04=b04; r->v174=b04?*(DWORD*)(b04+0x174):0xFFFFFFFF;
    e28=*(DWORD*)(m+0xE28); r->e28=e28;
    if(e28){r->e20=*(DWORD*)(e28+0x20);r->e24=*(DWORD*)(e28+0x24);}else{r->e20=r->e24=0xFFFFFFFF;}
}
__declspec(naked) static void m55_s1(void){__asm{
    pushfd
    pushad
    push esp
    call m196_cap_ctx
    add esp,4
    push 6
    push esi
    push 1
    call m55_cap
    add esp,12
    popad
    popfd
    mov dword ptr [esi+80h],6
    jmp dword ptr [g_m55_c1]
}}
__declspec(naked) static void m55_s2(void){__asm{
    pushfd
    pushad
    push 2
    push esi
    push 2
    call m55_cap
    add esp,12
    popad
    popfd
    mov dword ptr [esi+80h],2
    jmp dword ptr [g_m55_c2]
}}
__declspec(naked) static void m55_s5(void){__asm{
    pushfd
    pushad
    push 7
    push esi
    push 5
    call m55_cap
    add esp,12
    popad
    popfd
    mov dword ptr [esi+80h],7
    jmp dword ptr [g_m55_c5]
}}
__declspec(naked) static void m55_s6(void){__asm{
    pushfd
    pushad
    push 8
    push esi
    push 6
    call m55_cap
    add esp,12
    popad
    popfd
    mov dword ptr [esi+80h],8
    jmp dword ptr [g_m55_c6]
}}
__declspec(naked) static void m55_s7(void){__asm{
    pushfd
    pushad
    push 5
    push esi
    push 7
    call m55_cap
    add esp,12
    popad
    popfd
    mov dword ptr [esi+80h],5
    jmp dword ptr [g_m55_c7]
}}
__declspec(naked) static void m55_s3(void){__asm{
    pushfd
    pushad
    push ebp
    push esi
    push 3
    call m55_cap
    add esp,12
    popad
    popfd
    mov dword ptr [esi+80h],ebp
    jmp dword ptr [g_m55_c3]
}}
__declspec(naked) static void m55_s4(void){__asm{
    pushfd
    pushad
    push ebp
    push esi
    push 4
    call m55_cap
    add esp,12
    popad
    popfd
    mov dword ptr [esi+80h],ebp
    jmp dword ptr [g_m55_c4]
}}
static int m55_hook(BYTE*p,DWORD len,void*fn,DWORD*cont,const BYTE*sig,DWORD siglen,const char*err){
    DWORD old,tmp,i; for(i=0;i<siglen;i++)if(p[i]!=sig[i]){append_line(err);return 0;}
    *cont=(DWORD)(p+len); if(!pVirtualProtect(p,len,0x40,&old)){append_line("M55 protect fail");return 0;}
    p[0]=0xE9; *(DWORD*)(p+1)=(DWORD)fn-(DWORD)(p+5); for(i=5;i<len;i++)p[i]=0x90; pVirtualProtect(p,len,old,&tmp); return 1;
}
static void install_m55_once(void){
    BYTE*exe;
    static const BYTE s6[]={0xC7,0x86,0x80,0x00,0x00,0x00,0x06,0x00,0x00,0x00};
    static const BYTE s2[]={0xC7,0x86,0x80,0x00,0x00,0x00,0x02,0x00,0x00,0x00};
    static const BYTE sr[]={0x89,0xAE,0x80,0x00,0x00,0x00};
    static const BYTE s7[]={0xC7,0x86,0x80,0x00,0x00,0x00,0x07,0x00,0x00,0x00};
    static const BYTE s8[]={0xC7,0x86,0x80,0x00,0x00,0x00,0x08,0x00,0x00,0x00};
    static const BYTE s5[]={0xC7,0x86,0x80,0x00,0x00,0x00,0x05,0x00,0x00,0x00};
    if(g_m55_inst)return; g_m55_inst=1; if(!pVirtualProtect&&!init_kernel()){append_line("M55 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe"); if(!exe){append_line("M55 exe missing");return;}
    m196_snapshot_code(exe);
    if(!m55_hook(exe+0x24E46C,10,m55_s1,&g_m55_c1,s6,10,"M55 64E46C mismatch"))return;
    if(!m55_hook(exe+0x24E5A9,10,m55_s2,&g_m55_c2,s2,10,"M55 64E5A9 mismatch"))return;
    if(!m55_hook(exe+0x24E5C0,6,m55_s3,&g_m55_c3,sr,6,"M55 64E5C0 mismatch"))return;
    if(!m55_hook(exe+0x24E5DE,6,m55_s4,&g_m55_c4,sr,6,"M55 64E5DE mismatch"))return;
    if(!m55_hook(exe+0x24E690,10,m55_s5,&g_m55_c5,s7,10,"M55 64E690 mismatch"))return;
    if(!m55_hook(exe+0x24E742,10,m55_s6,&g_m55_c6,s8,10,"M55 64E742 mismatch"))return;
    if(!m55_hook(exe+0x24E7F2,10,m55_s7,&g_m55_c7,s5,10,"M55 64E7F2 mismatch"))return;
    append_line("M55 status80 writers installed 64E46C 64E5A9 64E5C0 64E5DE 64E690 64E742 64E7F2");
}
static void m55_dump(void){
    DWORD i; char n[16]; append_line("=== STATUS80_WRITERS_055_BEGIN ===");
    append_text("M55 JOIN_MGR=");u32hex(n,g_join_mgr);append_line(n);
    for(i=0;i<g_m55_n;i++){M55_ROW*r=&g_m55[i];
        append_text("M55 pid=");u32hex(n,r->pid);append_text(n); append_text(" site=");u32hex(n,r->site);append_text(n);
        append_text(" mgr=");u32hex(n,r->mgr);append_text(n); append_text(" join=");u32hex(n,r->is_join);append_text(n);
        append_text(" state68=");u32hex(n,r->state68);append_text(n); append_text(" statusOld=");u32hex(n,r->old_status);append_text(n);
        append_text(" statusNew=");u32hex(n,r->new_status);append_text(n); append_text(" AF8=");u32hex(n,r->af8);append_text(n);
        append_text(" E04=");u32hex(n,r->e04);append_text(n); append_text(" F60=");u32hex(n,r->f60);append_text(n);
        append_text(" V174=");u32hex(n,r->v174);append_text(n); append_text(" E20=");u32hex(n,r->e20);append_text(n);
        append_text(" E24=");u32hex(n,r->e24);append_line(n);
    }
    append_line("=== STATUS80_WRITERS_055_END ===");
    m196_dump();
}



/* ----- 0.56 state7 client-send tracer -----
   Hooks the unique periodic client-state send call at 652399 -> 65FC30.
   This path is only reachable from state7 / AF8==0 with F60 0 or 1 and
   the 2-second timer expired. Diagnostic only: arguments and original
   call are preserved exactly. */
typedef struct {
    DWORD pid,mgr,state68,status80,af8,e04,f60,v174;
    DWORD t700,t704,t708,t710,t714;
    DWORD arg1,arg2,a10,a14,a20,a24,ret;
} M56_ROW;
#define M56_MAX 64
static M56_ROW g_m56[M56_MAX];
static DWORD g_m56_n=0,g_m56_inst=0,g_m56_orig=0,g_m61_post_n=0;
static void m56_cap(void*vp,DWORD a1,DWORD a2){
    BYTE*m=(BYTE*)vp; DWORD ca8=0,b04=0; M56_ROW*r;
    if(!m || (DWORD)m!=g_join_mgr || !g_m49_injects || g_m56_n>=M56_MAX)return;
    r=&g_m56[g_m56_n++]; mem_zero(r,sizeof(*r)); r->ret=0xFFFFFFFF;
    r->pid=local_instance_tag(); r->mgr=(DWORD)m;
    r->state68=*(DWORD*)(m+0x68); r->status80=*(DWORD*)(m+0x80);
    r->af8=(DWORD)*(BYTE*)(m+0xAF8); r->e04=(DWORD)*(BYTE*)(m+0xE04); r->f60=*(DWORD*)(m+0xF60);
    ca8=*(DWORD*)(m+0xCA8); if(ca8)b04=*(DWORD*)(ca8+0xB04); r->v174=b04?*(DWORD*)(b04+0x174):0xFFFFFFFF;
    r->t700=*(DWORD*)(m+0x700); r->t704=*(DWORD*)(m+0x704); r->t708=*(DWORD*)(m+0x708); r->t710=*(DWORD*)(m+0x710); r->t714=*(DWORD*)(m+0x714);
    r->arg1=a1; r->arg2=a2;
    if(a1){r->a10=*(DWORD*)(a1+0); r->a14=*(DWORD*)(a1+4);}else{r->a10=r->a14=0xFFFFFFFF;}
    if(a2){r->a20=*(DWORD*)(a2+0); r->a24=*(DWORD*)(a2+4);}else{r->a20=r->a24=0xFFFFFFFF;}
}
static void m61_post(DWORD retv){
    if(g_m61_post_n<g_m56_n){ g_m56[g_m61_post_n].ret=(retv&0xFF); g_m61_post_n++; }
}
__declspec(naked) static void m56_send_wrapper(void){__asm{
    pushfd
    pushad
    mov eax,dword ptr [esp+40]
    mov edx,dword ptr [esp+44]
    push edx
    push eax
    push esi
    call m56_cap
    add esp,12
    popad
    popfd
    mov eax,dword ptr [esp+4]
    mov edx,dword ptr [esp+8]
    push edx
    push eax
    call dword ptr [g_m56_orig]
    push eax
    push eax
    call m61_post
    add esp,4
    pop eax
    ret 8
}}
static void install_m56_once(void){
    BYTE*exe,*p; DWORD old,tmp;
    if(g_m56_inst)return; g_m56_inst=1;
    if(!pVirtualProtect&&!init_kernel()){append_line("M56 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe"); if(!exe){append_line("M56 exe missing");return;}
    p=exe+0x252399;
    if(!(p[0]==0xE8 && p[1]==0x92 && p[2]==0xD8 && p[3]==0x00 && p[4]==0x00)){append_line("M56 652399 mismatch; not installed");return;}
    g_m56_orig=(DWORD)(exe+0x25FC30);
    if(!pVirtualProtect(p,5,0x40,&old)){append_line("M56 protect fail");return;}
    p[0]=0xE8; *(DWORD*)(p+1)=(DWORD)m56_send_wrapper-(DWORD)(p+5);
    pVirtualProtect(p,5,old,&tmp);
    append_line("M61 state7 client send return tracer installed 652399 -> 65FC30");
}
static void m56_dump(void){
    DWORD i; char n[16]; append_line("=== STATE7_SEND_056_BEGIN ===");
    append_text("M56 JOIN_MGR=");u32hex(n,g_join_mgr);append_text(n); append_text(" HITS=");u32hex(n,g_m56_n);append_line(n);
    for(i=0;i<g_m56_n;i++){M56_ROW*r=&g_m56[i];
        append_text("M56 pid=");u32hex(n,r->pid);append_text(n); append_text(" mgr=");u32hex(n,r->mgr);append_text(n);
        append_text(" state68=");u32hex(n,r->state68);append_text(n); append_text(" status80=");u32hex(n,r->status80);append_text(n);
        append_text(" AF8=");u32hex(n,r->af8);append_text(n); append_text(" E04=");u32hex(n,r->e04);append_text(n); append_text(" F60=");u32hex(n,r->f60);append_text(n);
        append_text(" V174=");u32hex(n,r->v174);append_text(n); append_text(" T700=");u32hex(n,r->t700);append_text(n); append_text(" T704=");u32hex(n,r->t704);append_text(n);
        append_text(" T708=");u32hex(n,r->t708);append_text(n); append_text(" T710=");u32hex(n,r->t710);append_text(n); append_text(" T714=");u32hex(n,r->t714);append_text(n);
        append_text(" A1=");u32hex(n,r->arg1);append_text(n); append_text(" A2=");u32hex(n,r->arg2);append_text(n);
        append_text(" A1[0]=");u32hex(n,r->a10);append_text(n); append_text(" A1[4]=");u32hex(n,r->a14);append_text(n);
        append_text(" A2[0]=");u32hex(n,r->a20);append_text(n); append_text(" A2[4]=");u32hex(n,r->a24);append_text(n); append_text(" RET=");u32hex(n,r->ret);append_line(n);
    }
    append_line("=== STATE7_SEND_056_END ===");
}



/* ----- 0.58 validated event-9 callback target tracer -----
   Hooks the same 6522C1 site, but snapshots EDX and independently resolves
   [ESI] / [[ESI]+4] BEFORE any helper call.  This validates the virtual target
   without relying on registers surviving the tracer. Diagnostic only. */
typedef struct {
    DWORD pid,stage,mgr,vtbl,regtarget,slottarget,eventptr,eventval;
    DWORD state68,status80,f60,af8,e04,e28,ca8;
} M57_ROW;
#define M57_MAX 32
static M57_ROW g_m57[M57_MAX];
static DWORD g_m57_n=0,g_m57_inst=0,g_m57_cont=0;
static DWORD g_m58_saved_vtbl=0,g_m58_saved_regtarget=0,g_m58_saved_slottarget=0,g_m58_saved_eventptr=0;
static void m57_cap(DWORD stage,void*vp,DWORD vtbl,DWORD regtarget,DWORD slottarget,DWORD eventptr){
    BYTE*m=(BYTE*)vp; M57_ROW*r;
    if(!m || (DWORD)m!=g_join_mgr || !g_m49_injects || g_m57_n>=M57_MAX)return;
    r=&g_m57[g_m57_n++]; mem_zero(r,sizeof(*r));
    r->pid=local_instance_tag(); r->stage=stage; r->mgr=(DWORD)m;
    r->vtbl=vtbl; r->regtarget=regtarget; r->slottarget=slottarget;
    r->eventptr=eventptr; r->eventval=(stage==1 && eventptr)?*(DWORD*)eventptr:0xFFFFFFFF;
    r->state68=*(DWORD*)(m+0x68); r->status80=*(DWORD*)(m+0x80); r->f60=*(DWORD*)(m+0xF60);
    r->af8=(DWORD)*(BYTE*)(m+0xAF8); r->e04=(DWORD)*(BYTE*)(m+0xE04);
    r->e28=*(DWORD*)(m+0xE28); r->ca8=*(DWORD*)(m+0xCA8);
}
__declspec(naked) static void m57_event9_wrapper(void){__asm{
    /* Snapshot the actual machine state before any pushes/helper calls. */
    mov dword ptr [g_m58_saved_regtarget],edx
    mov eax,dword ptr [esi]
    mov dword ptr [g_m58_saved_vtbl],eax
    mov eax,dword ptr [eax+4]
    mov dword ptr [g_m58_saved_slottarget],eax
    mov eax,esp
    mov dword ptr [g_m58_saved_eventptr],eax

    pushfd
    pushad
    push dword ptr [g_m58_saved_eventptr]
    push dword ptr [g_m58_saved_slottarget]
    push dword ptr [g_m58_saved_regtarget]
    push dword ptr [g_m58_saved_vtbl]
    push esi
    push 1
    call m57_cap
    add esp,24
    popad
    popfd

    /* Replay the original instructions and call the ORIGINAL EDX target. */
    mov dword ptr [esp+18h],esp
    call edx

    pushfd
    pushad
    push 0
    push dword ptr [g_m58_saved_slottarget]
    push dword ptr [g_m58_saved_regtarget]
    push dword ptr [g_m58_saved_vtbl]
    push esi
    push 2
    call m57_cap
    add esp,24
    popad
    popfd
    jmp dword ptr [g_m57_cont]
}}
static void install_m57_once(void){
    BYTE*exe,*p; DWORD old,tmp;
    if(g_m57_inst)return; g_m57_inst=1;
    if(!pVirtualProtect&&!init_kernel()){append_line("M58 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe"); if(!exe){append_line("M58 exe missing");return;}
    p=exe+0x2522C1;
    if(!(p[0]==0x89&&p[1]==0x64&&p[2]==0x24&&p[3]==0x18&&p[4]==0xFF&&p[5]==0xD2)){
        append_line("M58 6522C1 mismatch; not installed");return;
    }
    g_m57_cont=(DWORD)(p+6);
    if(!pVirtualProtect(p,6,0x40,&old)){append_line("M58 protect fail");return;}
    p[0]=0xE9; *(DWORD*)(p+1)=(DWORD)m57_event9_wrapper-(DWORD)(p+5); p[5]=0x90;
    pVirtualProtect(p,6,old,&tmp);
    append_line("M59 event9 module-owner tracer installed 6522C1/6522C5");
}
static void m57_dump(void){
    DWORD i; char n[16];
    append_line("=== EVENT9_CALLBACK_059_BEGIN ===");
    { BYTE* eb=(BYTE*)find_module("Shadowrun.exe"); BYTE* xb=(BYTE*)find_module("xlive.dll"); char z[16]; append_text("M59 MODULES exe="); u32hex(z,(DWORD)eb); append_text(z); append_text(" xlive="); u32hex(z,(DWORD)xb); append_text(z); if(xb){ append_text(" target_minus_xlive="); u32hex(z,(g_m57_n?g_m57[0].regtarget:0)-(DWORD)xb); append_text(z);} append_line(""); }
    append_text("M59 JOIN_MGR=");u32hex(n,g_join_mgr);append_text(n);append_text(" HITS=");u32hex(n,g_m57_n);append_line(n);
    for(i=0;i<g_m57_n;i++){M57_ROW*r=&g_m57[i];
        append_text("M59 pid=");u32hex(n,r->pid);append_text(n);append_text(" stage=");u32hex(n,r->stage);append_text(n);
        append_text(" mgr=");u32hex(n,r->mgr);append_text(n);append_text(" vtbl=");u32hex(n,r->vtbl);append_text(n);
        append_text(" regtarget=");u32hex(n,r->regtarget);append_text(n);append_text(" slottarget=");u32hex(n,r->slottarget);append_text(n);append_text(" match=");u32hex(n,(r->regtarget==r->slottarget));append_text(n);append_text(" eventptr=");u32hex(n,r->eventptr);append_text(n);
        append_text(" event=");u32hex(n,r->eventval);append_text(n);append_text(" state68=");u32hex(n,r->state68);append_text(n);
        append_text(" status80=");u32hex(n,r->status80);append_text(n);append_text(" F60=");u32hex(n,r->f60);append_text(n);
        append_text(" AF8=");u32hex(n,r->af8);append_text(n);append_text(" E04=");u32hex(n,r->e04);append_text(n);
        append_text(" E28=");u32hex(n,r->e28);append_text(n);append_text(" CA8=");u32hex(n,r->ca8);append_line(n);
    }
    append_line("=== EVENT9_CALLBACK_059_END ===");
}



/* ----- 0.62 accepted-send queue-path tracer -----
   Hooks only the 65FD0E -> 663DA0 call used by 65FC30. 0.61 proved
   this call returns TRUE. Capture the network object's ring indices and
   relevant flags before/after so we can identify which success path in
   663DA0 actually accepted the client state message. Diagnostic only. */
typedef struct {
    DWORD pid,net,msg,flag,ret;
    DWORD pre2340,pre2344,pre2564,preA7F8,preA866,preA867,preA86A;
    DWORD post2340,post2344,post2564,postA7F8,postA866,postA867,postA86A;
    DWORD msg0,msg4,msg18,msg48;
} M62_ROW;
#define M62_MAX 64
static M62_ROW g_m62[M62_MAX];
static DWORD g_m62_n=0,g_m62_post_n=0,g_m62_inst=0,g_m62_orig=0;
static void m62_pre(BYTE*n,DWORD msg,DWORD flag){
    M62_ROW*r;
    if(!n || !g_sync4_active || g_m62_n>=M62_MAX)return;
    r=&g_m62[g_m62_n++]; mem_zero(r,sizeof(*r));
    r->pid=local_instance_tag(); r->net=(DWORD)n; r->msg=msg; r->flag=flag; r->ret=0xFFFFFFFF;
    r->pre2340=*(DWORD*)(n+0x2340); r->pre2344=*(DWORD*)(n+0x2344); r->pre2564=*(DWORD*)(n+0x2564); r->preA7F8=*(DWORD*)(n+0xA7F8);
    r->preA866=(DWORD)*(BYTE*)(n+0xA866); r->preA867=(DWORD)*(BYTE*)(n+0xA867); r->preA86A=(DWORD)*(BYTE*)(n+0xA86A);
    if(msg){ r->msg0=*(DWORD*)(msg+0); r->msg4=*(DWORD*)(msg+4); r->msg18=*(DWORD*)(msg+0x18); r->msg48=*(DWORD*)(msg+0x48); }
    else r->msg0=r->msg4=r->msg18=r->msg48=0xFFFFFFFF;
    { char z[16]; append_text("SYNC4 ENQUEUE_PRE t_ms=");u32hex(z,pGetTickCount?pGetTickCount():0);append_text(z);
      append_text(" n=");u32hex(z,g_m62_n);append_text(z);append_text(" net=");u32hex(z,(DWORD)n);append_text(z);
      append_text(" msg=");u32hex(z,msg);append_text(z);append_text(" flag=");u32hex(z,flag);append_text(z);
      append_text(" q2340=");u32hex(z,r->pre2340);append_text(z);append_text(" q2344=");u32hex(z,r->pre2344);append_text(z);
      append_text(" m0=");u32hex(z,r->msg0);append_text(z);append_text(" m4=");u32hex(z,r->msg4);append_line(z); }
}
static void m62_post(BYTE*n,DWORD retv){
    M62_ROW*r;
    if(g_m62_post_n>=g_m62_n)return;
    r=&g_m62[g_m62_post_n++]; r->ret=(retv&0xFF);
    if(!n)return;
    r->post2340=*(DWORD*)(n+0x2340); r->post2344=*(DWORD*)(n+0x2344); r->post2564=*(DWORD*)(n+0x2564); r->postA7F8=*(DWORD*)(n+0xA7F8);
    r->postA866=(DWORD)*(BYTE*)(n+0xA866); r->postA867=(DWORD)*(BYTE*)(n+0xA867); r->postA86A=(DWORD)*(BYTE*)(n+0xA86A);
    { char z[16]; append_text("SYNC4 ENQUEUE_POST t_ms=");u32hex(z,pGetTickCount?pGetTickCount():0);append_text(z);
      append_text(" n=");u32hex(z,g_m62_post_n);append_text(z);append_text(" msg=");u32hex(z,r->msg);append_text(z);
      append_text(" ret=");u32hex(z,r->ret);append_text(z);append_text(" q2340=");u32hex(z,r->pre2340);append_text(z);append_text("->");u32hex(z,r->post2340);append_text(z);
      append_text(" q2344=");u32hex(z,r->pre2344);append_text(z);append_text("->");u32hex(z,r->post2344);append_line(z); }
}
__declspec(naked) static void m62_queue_wrapper(void){__asm{
    pushfd
    pushad
    mov eax,dword ptr [esp+40]
    mov edx,dword ptr [esp+44]
    push edx
    push eax
    push ecx
    call m62_pre
    add esp,12
    popad
    popfd
    mov eax,dword ptr [esp+4]
    mov edx,dword ptr [esp+8]
    push ecx
    push edx
    push eax
    call dword ptr [g_m62_orig]
    pop ecx
    push eax
    push eax
    push ecx
    call m62_post
    add esp,8
    pop eax
    ret 8
}}
static void install_m62_once(void){
    BYTE*exe,*p; DWORD old,tmp;
    if(g_m62_inst)return; g_m62_inst=1;
    if(!pVirtualProtect&&!init_kernel()){append_line("M62 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe"); if(!exe){append_line("M62 exe missing");return;}
    p=exe+0x25FD0E;
    if(!(p[0]==0xE8 && p[1]==0x8D && p[2]==0x40 && p[3]==0x00 && p[4]==0x00)){append_line("M62 65FD0E mismatch; not installed");return;}
    g_m62_orig=(DWORD)(exe+0x263DA0);
    if(!pVirtualProtect(p,5,0x40,&old)){append_line("M62 protect fail");return;}
    p[0]=0xE8; *(DWORD*)(p+1)=(DWORD)m62_queue_wrapper-(DWORD)(p+5);
    pVirtualProtect(p,5,old,&tmp);
    append_line("M62 accepted-send queue tracer installed 65FD0E -> 663DA0");
}
static void m62_dump(void){
    DWORD i; char n[16]; append_line("=== ACCEPTED_SEND_QUEUE_062_BEGIN ===");
    append_text("M62 HITS=");u32hex(n,g_m62_n);append_line(n);
    for(i=0;i<g_m62_n;i++){M62_ROW*r=&g_m62[i];
        append_text("M62 pid=");u32hex(n,r->pid);append_text(n); append_text(" NET=");u32hex(n,r->net);append_text(n); append_text(" MSG=");u32hex(n,r->msg);append_text(n);
        append_text(" FLAG=");u32hex(n,r->flag);append_text(n); append_text(" RET=");u32hex(n,r->ret);append_text(n);
        append_text(" Q2340=");u32hex(n,r->pre2340);append_text(n);append_text("->");u32hex(n,r->post2340);append_text(n);
        append_text(" Q2344=");u32hex(n,r->pre2344);append_text(n);append_text("->");u32hex(n,r->post2344);append_text(n);
        append_text(" Q2564=");u32hex(n,r->pre2564);append_text(n);append_text("->");u32hex(n,r->post2564);append_text(n);
        append_text(" A7F8=");u32hex(n,r->preA7F8);append_text(n);append_text("->");u32hex(n,r->postA7F8);append_text(n);
        append_text(" A866=");u32hex(n,r->preA866);append_text(n);append_text("->");u32hex(n,r->postA866);append_text(n);
        append_text(" A867=");u32hex(n,r->preA867);append_text(n);append_text("->");u32hex(n,r->postA867);append_text(n);
        append_text(" A86A=");u32hex(n,r->preA86A);append_text(n);append_text("->");u32hex(n,r->postA86A);append_text(n);
        append_text(" M0=");u32hex(n,r->msg0);append_text(n); append_text(" M4=");u32hex(n,r->msg4);append_text(n); append_text(" M18=");u32hex(n,r->msg18);append_text(n); append_text(" M48=");u32hex(n,r->msg48);append_line(n);
    }
    append_line("=== ACCEPTED_SEND_QUEUE_062_END ===");
}



/* ----- 0.63 accepted-message dispatch classifier -----
   0.62 proved each state7 message enters the normal 0x2340 producer ring.
   Classify those exact message pointers when 664100 later processes them:
   site 1 = rejected/destroyed at 6642F6, site 2 = accepted/scheduled at 6643EF.
   Diagnostic only; no behavior change. */
typedef struct { DWORD pid,site,msg,m0,m4,m18,m48; } M63_ROW;
#define M63_MAX 64
static M63_ROW g_m63[M63_MAX];
static DWORD g_m63_n=0,g_m63_inst=0,g_m63_drop_cont=0,g_m63_send_cont=0;
static int m63_is_m62_msg(DWORD msg){ DWORD i; for(i=0;i<g_m62_n;i++) if(g_m62[i].msg==msg) return 1; return 0; }
static void m63_cap(DWORD site,DWORD msg){ M63_ROW*r; if(!msg || !m63_is_m62_msg(msg) || g_m63_n>=M63_MAX)return; r=&g_m63[g_m63_n++]; mem_zero(r,sizeof(*r)); r->pid=local_instance_tag(); r->site=site; r->msg=msg; r->m0=*(DWORD*)(msg+0); r->m4=*(DWORD*)(msg+4); r->m18=*(DWORD*)(msg+0x18); r->m48=*(DWORD*)(msg+0x48); }
__declspec(naked) static void m63_drop_wrapper(void){__asm{
    pushfd
    pushad
    push edi
    push 1
    call m63_cap
    add esp,8
    popad
    popfd
    mov edx,dword ptr [edi]
    mov eax,dword ptr [edx]
    push 1
    jmp dword ptr [g_m63_drop_cont]
}}
__declspec(naked) static void m63_send_wrapper(void){__asm{
    pushfd
    pushad
    mov eax,dword ptr [esp+5Ch]
    push eax
    push 2
    call m63_cap
    add esp,8
    popad
    popfd
    mov eax,dword ptr [esp+38h]
    push ebp
    jmp dword ptr [g_m63_send_cont]
}}
static void install_m63_once(void){
    BYTE*exe,*p; DWORD old,tmp;
    if(g_m63_inst)return; g_m63_inst=1;
    if(!pVirtualProtect&&!init_kernel()){append_line("M63 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe"); if(!exe){append_line("M63 exe missing");return;}
    p=exe+0x2642F6;
    if(!(p[0]==0x8B&&p[1]==0x17&&p[2]==0x8B&&p[3]==0x02&&p[4]==0x6A&&p[5]==0x01)){append_line("M63 6642F6 mismatch; not installed");return;}
    g_m63_drop_cont=(DWORD)(p+6); if(!pVirtualProtect(p,6,0x40,&old)){append_line("M63 drop protect fail");return;} p[0]=0xE9; *(DWORD*)(p+1)=(DWORD)m63_drop_wrapper-(DWORD)(p+5); p[5]=0x90; pVirtualProtect(p,6,old,&tmp);
    p=exe+0x2643EF;
    if(!(p[0]==0x8B&&p[1]==0x44&&p[2]==0x24&&p[3]==0x38)){append_line("M63 6643EF mismatch; send not installed");return;}
    g_m63_send_cont=(DWORD)(p+4); if(!pVirtualProtect(p,4,0x40,&old)){append_line("M63 send protect fail");return;}
    /* 4-byte instruction cannot hold a near JMP. Use the following PUSH EBP too (5 bytes total). */
    /* Restore protection and install over 5 bytes: mov eax,[esp+38] ; push ebp. */
    pVirtualProtect(p,4,old,&tmp);
    if(!pVirtualProtect(p,5,0x40,&old)){append_line("M63 send protect2 fail");return;} g_m63_send_cont=(DWORD)(p+5); p[0]=0xE9; *(DWORD*)(p+1)=(DWORD)m63_send_wrapper-(DWORD)(p+5); pVirtualProtect(p,5,old,&tmp);
    append_line("M63 accepted-message dispatch classifier installed 6642F6/6643EF");
}
static void m63_dump(void){ DWORD i; char n[16]; append_line("=== ACCEPTED_DISPATCH_063_BEGIN ==="); append_text("M63 HITS=");u32hex(n,g_m63_n);append_line(n); for(i=0;i<g_m63_n;i++){M63_ROW*r=&g_m63[i]; append_text("M63 pid=");u32hex(n,r->pid);append_text(n);append_text(" site=");u32hex(n,r->site);append_text(n);append_text(" MSG=");u32hex(n,r->msg);append_text(n);append_text(" M0=");u32hex(n,r->m0);append_text(n);append_text(" M4=");u32hex(n,r->m4);append_text(n);append_text(" M18=");u32hex(n,r->m18);append_text(n);append_text(" M48=");u32hex(n,r->m48);append_line(n);} append_line("=== ACCEPTED_DISPATCH_063_END ==="); }



/* ----- 0.64 producer-ring consumer classifier -----
   0.63 saw no exact M62 pointer at 664100 exits. There are three distinct
   consumers of NET+2344. Identify which one actually pops each M62 pointer.
   site 1 = 664D70 path (discard/destructor), site 2 = 665053 path (664100),
   site 3 = 665692 path (alternate processing). Diagnostic only. */
typedef struct { DWORD pid,site,msg,m0,m4,m18,m48; } M64_ROW;
#define M64_MAX 64
static M64_ROW g_m64[M64_MAX];
static DWORD g_m64_n=0,g_m64_inst=0,g_m64_c1=0,g_m64_c2=0,g_m64_c3=0;
static void m64_cap(DWORD site,DWORD msg){ M64_ROW*r; if(!msg || !m63_is_m62_msg(msg) || g_m64_n>=M64_MAX)return; r=&g_m64[g_m64_n++]; mem_zero(r,sizeof(*r)); r->pid=local_instance_tag();r->site=site;r->msg=msg;r->m0=*(DWORD*)(msg+0);r->m4=*(DWORD*)(msg+4);r->m18=*(DWORD*)(msg+0x18);r->m48=*(DWORD*)(msg+0x48); { char z[16]; append_text("SYNC4 CONSUMER t_ms=");u32hex(z,pGetTickCount?pGetTickCount():0);append_text(z);append_text(" site=");u32hex(z,site);append_text(z);append_text(" msg=");u32hex(z,msg);append_text(z);append_text(" m0=");u32hex(z,r->m0);append_text(z);append_text(" m4=");u32hex(z,r->m4);append_line(z);} }
__declspec(naked) static void m64_c1_wrap(void){__asm{
    pushfd
    pushad
    push ebp
    push 1
    call m64_cap
    add esp,8
    popad
    popfd
    add eax,1
    and eax,7Fh
    jmp dword ptr [g_m64_c1]
}}
__declspec(naked) static void m64_c2_wrap(void){__asm{
    pushfd
    pushad
    push edi
    push 2
    call m64_cap
    add esp,8
    popad
    popfd
    add eax,1
    and eax,7Fh
    jmp dword ptr [g_m64_c2]
}}
__declspec(naked) static void m64_c3_wrap(void){__asm{
    pushfd
    pushad
    push esi
    push 3
    call m64_cap
    add esp,8
    popad
    popfd
    add eax,1
    and eax,7Fh
    jmp dword ptr [g_m64_c3]
}}
static int m64_patch6(BYTE*p,void*fn,DWORD*cont){DWORD old,tmp;if(!(p[0]==0x83&&p[1]==0xC0&&p[2]==0x01&&p[3]==0x83&&p[4]==0xE0&&p[5]==0x7F))return 0;*cont=(DWORD)(p+6);if(!pVirtualProtect(p,6,0x40,&old))return 0;p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)fn-(DWORD)(p+5);p[5]=0x90;pVirtualProtect(p,6,old,&tmp);return 1;}
static void install_m68_once(void);
static void install_m64_once(void){BYTE*exe;if(g_m64_inst)return;g_m64_inst=1;if(!pVirtualProtect&&!init_kernel()){append_line("M64 init fail");return;}exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M64 exe missing");return;}if(!m64_patch6(exe+0x264D77,m64_c1_wrap,&g_m64_c1)){append_line("M64 664D77 mismatch; not installed");return;}if(!m64_patch6(exe+0x26505A,m64_c2_wrap,&g_m64_c2)){append_line("M64 66505A mismatch; partial");return;}if(!m64_patch6(exe+0x265699,m64_c3_wrap,&g_m64_c3)){append_line("M64 665699 mismatch; partial");return;}append_line("M64 producer-ring consumer classifier installed 664D77/66505A/665699"); append_line("M65 state7 XWSASendTo caller tracer 665815"); append_line("M67 live inbound receive tracer XSocketRecvFrom/XWSARecvFrom"); install_m68_once(); install_m74_once();}
static void m64_dump(void){DWORD i;char n[16];append_line("=== QUEUE_CONSUMER_064_BEGIN ===");append_text("M64 HITS=");u32hex(n,g_m64_n);append_line(n);for(i=0;i<g_m64_n;i++){M64_ROW*r=&g_m64[i];append_text("M64 pid=");u32hex(n,r->pid);append_text(n);append_text(" site=");u32hex(n,r->site);append_text(n);append_text(" MSG=");u32hex(n,r->msg);append_text(n);append_text(" M0=");u32hex(n,r->m0);append_text(n);append_text(" M4=");u32hex(n,r->m4);append_text(n);append_text(" M18=");u32hex(n,r->m18);append_text(n);append_text(" M48=");u32hex(n,r->m48);append_line(n);}append_line("=== QUEUE_CONSUMER_064_END ===");}



/* M72: keep the proven-safe TYPE probe from 0.71 and add exactly one new
   diagnostic at the 65F70F -> 667BA0 registry lookup. The wrapper duplicates
   the parsed ID before calling the original stdcall-like function because
   667BA0 returns with `ret 4`. This preserves the original caller stack and
   lets us record both the ID and lookup result without changing semantics. */
typedef struct { DWORD pid,stage,msg,type,aux,err31,m38,m3c,m48,m4c; } M68_ROW;
#define M68_MAX 128
static M68_ROW g_m68[M68_MAX]; static DWORD g_m68_n=0,g_m68_inst=0;
static DWORD g_m68_type_cont=0,g_m68_lookup_fn=0,g_m68_type_ptr=0;
static void m68_cap(DWORD stage,void*msg,DWORD type,DWORD aux){
    M68_ROW*r; if(g_m68_n>=M68_MAX)return; r=&g_m68[g_m68_n++];
    r->pid=pGetCurrentProcessId?pGetCurrentProcessId():0;r->stage=stage;r->msg=(DWORD)(ULONG_PTR)msg;r->type=type;r->aux=aux;
    r->err31=0;r->m38=0;r->m3c=0;r->m48=0;r->m4c=0;
    { char n[16]; append_text("M103TYPE stage=");u32hex(n,stage);append_text(n);append_text(" msg=");u32hex(n,(DWORD)(ULONG_PTR)msg);append_text(n);append_text(" type=");u32hex(n,type);append_text(n);append_text(" aux=");u32hex(n,aux);append_line(n); }
}
static void m68_dump(void){DWORD i;char n[16];append_line("=== INBOUND_DISPATCH_073_BEGIN ===");append_text("M73 HITS=");u32hex(n,g_m68_n);append_line(n);for(i=0;i<g_m68_n;i++){M68_ROW*r=&g_m68[i];append_text("M73 pid=");u32hex(n,r->pid);append_text(n);append_text(" stage=");u32hex(n,r->stage);append_text(n);append_text(" MSG=");u32hex(n,r->msg);append_text(n);append_text(" TYPE=");u32hex(n,r->type);append_text(n);append_text(" AUX=");u32hex(n,r->aux);append_text(n);append_text(" ERR31=");u32hex(n,r->err31);append_text(n);append_text(" M38=");u32hex(n,r->m38);append_text(n);append_text(" M3C=");u32hex(n,r->m3c);append_text(n);append_text(" M48=");u32hex(n,r->m48);append_text(n);append_text(" M4C=");u32hex(n,r->m4c);append_line(n);}append_line("=== INBOUND_DISPATCH_073_END ===");}
__declspec(naked) static void m68_type_wrap(void){__asm{
    pushfd
    pushad
    push 0
    push ecx
    push esi
    push 1
    call m68_cap
    add esp,16
    popad
    popfd
    push eax
    mov eax,dword ptr [g_m68_type_ptr]
    cmp ecx,dword ptr [eax]
    pop eax
    jmp dword ptr [g_m68_type_cont]
}}
static void m72_lookup_cap(DWORD id,DWORD result);
/* Entry stack from 65F70F is [return][parsed_id]. Duplicate parsed_id so the
   real 667BA0 can consume the duplicate with ret 4. After it returns, the
   original [return][parsed_id] pair is still intact; we log EAX and then ret 4
   exactly as the original call would have done. */
__declspec(naked) static void m72_lookup_wrap(void){__asm{
    push dword ptr [esp+4]
    call dword ptr [g_m68_lookup_fn]
    pushfd
    pushad
    mov ecx,dword ptr [esp+28h]
    mov edx,dword ptr [esp+1Ch]
    push edx
    push ecx
    call m72_lookup_cap
    add esp,8
    popad
    popfd
    ret 4
}}
typedef struct { DWORD pid,id,result; } M72_LOOKUP_ROW;
#define M72_LOOKUP_MAX 128
static M72_LOOKUP_ROW g_m72_lookup[M72_LOOKUP_MAX]; static DWORD g_m72_lookup_n=0;
static void m72_lookup_cap(DWORD id,DWORD result){M72_LOOKUP_ROW*r;char n[16];if(g_m72_lookup_n>=M72_LOOKUP_MAX)return;r=&g_m72_lookup[g_m72_lookup_n++];r->pid=local_instance_tag();r->id=id;r->result=result;append_text("M103LOOKUP id=");u32hex(n,id);append_text(n);append_text(" result=");u32hex(n,result);append_line(n);}
static void m72_lookup_dump(void){DWORD i;char n[16];append_line("=== PEER_LOOKUP_073_BEGIN ===");append_text("M73LOOKUP HITS=");u32hex(n,g_m72_lookup_n);append_line(n);for(i=0;i<g_m72_lookup_n;i++){M72_LOOKUP_ROW*r=&g_m72_lookup[i];append_text("M73LOOKUP pid=");u32hex(n,r->pid);append_text(n);append_text(" ID=");u32hex(n,r->id);append_text(n);append_text(" RESULT=");u32hex(n,r->result);append_line(n);}append_line("=== PEER_LOOKUP_073_END ===");}
static int m68_patch_cmp6(BYTE*p,BYTE*exe){DWORD old,tmp;DWORD runtime_global=(DWORD)(ULONG_PTR)(exe+0x00CF5604);if(!(p[0]==0x3B&&p[1]==0x0D&&*(DWORD*)(p+2)==runtime_global))return 0;g_m68_type_ptr=runtime_global;g_m68_type_cont=(DWORD)(ULONG_PTR)(p+6);if(!pVirtualProtect(p,6,0x40,&old))return 0;p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)m68_type_wrap-(DWORD)(ULONG_PTR)(p+5);p[5]=0x90;pVirtualProtect(p,6,old,&tmp);return 1;}
static int m72_patch_lookup5(BYTE*p,BYTE*exe){DWORD old,tmp;if(!(p[0]==0xE8&&p[1]==0x8C&&p[2]==0x84&&p[3]==0x00&&p[4]==0x00))return 0;g_m68_lookup_fn=(DWORD)(ULONG_PTR)(exe+0x267BA0);if(!pVirtualProtect(p,5,0x40,&old))return 0;p[0]=0xE8;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)m72_lookup_wrap-(DWORD)(ULONG_PTR)(p+5);pVirtualProtect(p,5,old,&tmp);return 1;}

/* M73: after 0.72 proved the TYPE 0x93 registry lookup always succeeds,
   trace the exact virtual handler call that follows at static 65F71C..65F724.
   The wrapper replays the original 10 bytes and records object/vtable/target
   plus the handler return value. No behavior is intentionally changed. */
typedef struct { DWORD pid,obj,msg,vtable,target,ret; } M73_HANDLER_ROW;
#define M73_HANDLER_MAX 128
static M73_HANDLER_ROW g_m73_handler[M73_HANDLER_MAX];
static DWORD g_m73_handler_n=0,g_m73_handler_cont=0,g_m73_active=0xFFFFFFFFUL;
static void m73_handler_before(DWORD obj,DWORD msg){
    M73_HANDLER_ROW*r; DWORD vt=0,tgt=0;
    if(g_m73_handler_n>=M73_HANDLER_MAX){g_m73_active=0xFFFFFFFFUL;return;}
    r=&g_m73_handler[g_m73_handler_n];
    r->pid=local_instance_tag(); r->obj=obj; r->msg=msg; r->ret=0xFFFFFFFFUL;
    if(obj){ vt=*(DWORD*)(ULONG_PTR)obj; if(vt) tgt=*(DWORD*)(ULONG_PTR)(vt+8); }
    r->vtable=vt; r->target=tgt; g_m73_active=g_m73_handler_n; g_m73_handler_n++;
    { char n[16]; append_text("M103HANDLER obj=");u32hex(n,obj);append_text(n);append_text(" msg=");u32hex(n,msg);append_text(n);append_text(" vt=");u32hex(n,vt);append_text(n);append_text(" target=");u32hex(n,tgt);append_line(n); }
}
static void m73_handler_after(DWORD ret){
    if(g_m73_active<M73_HANDLER_MAX && g_m73_active<g_m73_handler_n)
        g_m73_handler[g_m73_active].ret=ret;
    { char n[16]; append_text("M103HANDLER_RET ret=");u32hex(n,ret);append_line(n); }
    g_m73_active=0xFFFFFFFFUL;
}
static void m73_handler_dump(void){DWORD i;char n[16];append_line("=== HANDLER_CALL_073_BEGIN ===");append_text("M73HANDLER HITS=");u32hex(n,g_m73_handler_n);append_line(n);for(i=0;i<g_m73_handler_n;i++){M73_HANDLER_ROW*r=&g_m73_handler[i];append_text("M73HANDLER pid=");u32hex(n,r->pid);append_text(n);append_text(" OBJ=");u32hex(n,r->obj);append_text(n);append_text(" MSG=");u32hex(n,r->msg);append_text(n);append_text(" VT=");u32hex(n,r->vtable);append_text(n);append_text(" TARGET=");u32hex(n,r->target);append_text(n);append_text(" RET=");u32hex(n,r->ret);append_line(n);}append_line("=== HANDLER_CALL_073_END ===");}
__declspec(naked) static void m73_handler_wrap(void){__asm{
    pushfd
    pushad
    mov eax,dword ptr [esp+1Ch]
    mov ecx,dword ptr [esp+04h]
    push ecx
    push eax
    call m73_handler_before
    add esp,8
    popad
    popfd
    mov edx,dword ptr [eax]
    mov ecx,eax
    mov eax,dword ptr [edx+08h]
    push esi
    call eax
    pushfd
    pushad
    mov ecx,dword ptr [esp+1Ch]
    push ecx
    call m73_handler_after
    add esp,4
    popad
    popfd
    jmp dword ptr [g_m73_handler_cont]
}}
static int m73_patch_handler10(BYTE*p){DWORD old,tmp;static const BYTE sig[10]={0x8B,0x10,0x8B,0xC8,0x8B,0x42,0x08,0x56,0xFF,0xD0};DWORD i;for(i=0;i<10;i++)if(p[i]!=sig[i])return 0;g_m73_handler_cont=(DWORD)(ULONG_PTR)(p+10);if(!pVirtualProtect(p,10,0x40,&old))return 0;p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)m73_handler_wrap-(DWORD)(ULONG_PTR)(p+5);for(i=5;i<10;i++)p[i]=0x90;pVirtualProtect(p,10,old,&tmp);return 1;}

static void install_m68_once(void){BYTE*exe;if(g_m68_inst)return;g_m68_inst=1;exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M73 exe missing");return;}if(!m68_patch_cmp6(exe+0x25F6DD,exe)){append_line("M73 65F6DD mismatch; not installed");return;}if(!m72_patch_lookup5(exe+0x25F70F,exe)){append_line("M73 65F70F mismatch; TYPE-only installed");return;}if(!m73_patch_handler10(exe+0x25F71C)){append_line("M73 65F71C mismatch; TYPE+lookup installed");return;}append_line("M73 safe TYPE + peer lookup + handler-call tracer installed 65F6DD/65F70F/65F71C");}

/* SR selector199.14 dedicated same-WAN host route preserved as the networking base for selector199.15. */
typedef char sr_pointer_must_be_32_bit[(sizeof(void*)==4)?1:-1];
typedef char sr_dword_must_be_32_bit[(sizeof(DWORD)==4)?1:-1];
typedef char sr_xnaddr_must_be_36_bytes[(sizeof(XNADDR)==36)?1:-1];
#define SR_SELECTOR101 1
#define SR_SELECTOR181 1
#define SR_SELECTOR184 1
#define SR_SELECTOR186 1
#define SR_SELECTOR187 1
#include "selector_trace.inc"


/* M105: ring-buffered exact fault-site observer for Shadowrun.exe +0x241A60.
   Protocol behavior remains identical to selector104/103/102/100.
   The original instruction is still executed unchanged after capture. */
#define M105_RING 16
typedef struct M105_SITE_ROW {
    DWORD seq,eax,ebx,ecx,edx,esi,edi,ebp,esp,ret;
    DWORD ce28;
    DWORD st[12];
    DWORD last_bytes,last_ip,last_port;
    DWORD pkt[8];
    DWORD pre[8]; /* 32 bytes centered around caller return: ret-16 .. ret+15 */
    DWORD call_op,call_target;
} M105_SITE_ROW;
static volatile M105_SITE_ROW g_m105_ring[M105_RING];
static volatile DWORD g_m105_hits=0;
static DWORD g_m104_cont=0,g_m104_inst=0;
static void m104_site_cap(DWORD *fr){
    DWORD i,*entry_sp,ret=0,seq,idx; M105_SITE_ROW *r;
    if(!fr)return;
    seq=g_m105_hits++;
    idx=seq&(M105_RING-1);
    r=(M105_SITE_ROW*)&g_m105_ring[idx];
    r->seq=seq;
    r->edi=fr[0]; r->esi=fr[1]; r->ebp=fr[2];
    /* fr[3] is ESP as seen by PUSHAD, after PUSHFD. True function-entry ESP is +4. */
    entry_sp=(DWORD*)(ULONG_PTR)(fr[3]+4);
    r->esp=(DWORD)(ULONG_PTR)entry_sp;
    r->ebx=fr[4]; r->edx=fr[5]; r->ecx=fr[6]; r->eax=fr[7];
    for(i=0;i<12;i++)r->st[i]=entry_sp?entry_sp[i]:0;
    ret=entry_sp?entry_sp[0]:0; r->ret=ret;
    r->ce28=r->ecx?*(DWORD*)(ULONG_PTR)(r->ecx+0xE28):0;
    r->last_bytes=g_m101_last_bytes; r->last_ip=g_m101_last_virt_ip; r->last_port=g_m101_last_virt_port;
    r->pkt[0]=g_m103_last_d0; r->pkt[1]=g_m103_last_d1; r->pkt[2]=g_m103_last_d2; r->pkt[3]=g_m103_last_d3;
    r->pkt[4]=g_m103_last_d4; r->pkt[5]=g_m103_last_d5; r->pkt[6]=g_m103_last_d6; r->pkt[7]=g_m103_last_d7;
    r->call_op=0; r->call_target=0;
    if(ret>0x00400020UL && ret<0x02000000UL){
        BYTE *q=(BYTE*)(ULONG_PTR)(ret-16);
        for(i=0;i<8;i++)r->pre[i]=*(DWORD*)(q+i*4);
        r->call_op=*(BYTE*)(ULONG_PTR)(ret-5);
        if(r->call_op==0xE8){
            LONG rel=*(LONG*)(ULONG_PTR)(ret-4);
            r->call_target=(DWORD)(ret+rel);
        }
    }else{
        for(i=0;i<8;i++)r->pre[i]=0;
    }
}
static volatile DWORD g_m108_null_hits=0,g_m108_false_hits=0,g_m108_null_pending=0;
static DWORD g_m108_code[24];
static DWORD g_m108_code_valid=0;

static void m108_dump_code(void){
    DWORD line,j; char n[16];
    if(!g_m108_code_valid){append_line("M108CODE unavailable");return;}
    for(line=0;line<3;line++){
        append_text("M108CODE base=0x011E286C off=");u32hex(n,line*32);append_text(n);
        for(j=0;j<8;j++){append_text(" ");u32hex(n,g_m108_code[line*8+j]);append_text(n);}
        append_line("");
    }
}
static void m108_null_log(DWORD *fr){
    DWORD ebx=0,ecx=0,edx=0,esi=0,edi=0,eax=0,glob=0; char n[16];
    if(fr){edi=fr[0];esi=fr[1];ebx=fr[4];edx=fr[5];ecx=fr[6];eax=fr[7];}
    glob=0; /* lean build: do not dereference historical absolute diagnostic global */
    g_m108_null_hits++;g_m108_null_pending=1;
    append_text("M108NULL hit=");u32hex(n,g_m108_null_hits);append_text(n);
    append_text(" ecx=");u32hex(n,ecx);append_text(n);
    append_text(" edi=");u32hex(n,edi);append_text(n);
    append_text(" ebx=");u32hex(n,ebx);append_text(n);
    append_text(" edx=");u32hex(n,edx);append_text(n);
    append_text(" esi=");u32hex(n,esi);append_text(n);
    append_text(" eax=");u32hex(n,eax);append_text(n);
    append_text(" global_249E24C=");u32hex(n,glob);append_text(n);
    append_text(" cont=");u32hex(n,0x011E286CUL);append_text(n);
    append_text(" bytes=");u32hex(n,g_m101_last_bytes);append_text(n);
    append_text(" ip=");u32hex(n,g_m101_last_virt_ip);append_text(n);
    append_text(" port=");u32hex(n,g_m101_last_virt_port);append_line(n);
    m108_dump_code();
}
static void m108_false_log(DWORD *fr){
    DWORD ebx=0,ecx=0,edx=0,esi=0,edi=0,eax=0,glob=0,pending; char n[16];
    if(fr){edi=fr[0];esi=fr[1];ebx=fr[4];edx=fr[5];ecx=fr[6];eax=fr[7];}
    glob=*(DWORD*)(ULONG_PTR)0x0249E24CUL;
    pending=g_m108_null_pending;g_m108_null_pending=0;g_m108_false_hits++;
    append_text("M108FALSE hit=");u32hex(n,g_m108_false_hits);append_text(n);
    append_text(" pending_null=");u32hex(n,pending);append_text(n);
    append_text(" eax=");u32hex(n,eax);append_text(n);
    append_text(" ecx=");u32hex(n,ecx);append_text(n);
    append_text(" edx=");u32hex(n,edx);append_text(n);
    append_text(" esi=");u32hex(n,esi);append_text(n);
    append_text(" edi=");u32hex(n,edi);append_text(n);
    append_text(" ebx=");u32hex(n,ebx);append_text(n);
    append_text(" global_249E24C=");u32hex(n,glob);append_text(n);
    append_text(" bytes=");u32hex(n,g_m101_last_bytes);append_text(n);
    append_text(" ip=");u32hex(n,g_m101_last_virt_ip);append_text(n);
    append_text(" port=");u32hex(n,g_m101_last_virt_port);append_line(n);
}

/* M108 retains M105's callee observer for valid calls. */
__declspec(naked) static void m104_site_wrap(void){__asm{
    pushfd
    pushad
    mov eax,esp
    push eax
    call m104_site_cap
    add esp,4
    popad
    popfd
    mov eax,dword ptr [ecx+0E28h]
    jmp dword ptr [g_m104_cont]
}}
static void install_m104_site(void){
    BYTE*exe,*p;DWORD old,tmp,i;static const BYTE sig[6]={0x8B,0x81,0x28,0x0E,0x00,0x00};
    if(g_m104_inst)return;g_m104_inst=1;exe=(BYTE*)find_module("Shadowrun.exe");
    if(!exe){append_line("M108CALLEE exe missing");return;}p=exe+0x241A60;
    for(i=0;i<6;i++)if(p[i]!=sig[i]){append_line("M108CALLEE 11A1A60 mismatch; not installed");return;}
    g_m104_cont=(DWORD)(ULONG_PTR)(p+6);
    if(!pVirtualProtect(p,6,0x40,&old)){append_line("M108CALLEE VirtualProtect failed");return;}
    p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)m104_site_wrap-(DWORD)(ULONG_PTR)(p+5);p[5]=0x90;
    pVirtualProtect(p,6,old,&tmp);append_line("M108CALLEE ring observer installed 11A1A60");
}

static DWORD g_m108_orig_target=0,g_m108_cont=0,g_m108_call_inst=0,g_m108_false_inst=0;
__declspec(naked) static void m108_call_wrap(void){__asm{
    test ecx,ecx
    jnz m108_call_orig
    pushfd
    pushad
    mov eax,esp
    push eax
    call m108_null_log
    add esp,4
    popad
    popfd
    /* Original 11E2861 pushes one stack argument (EBP) before the call.
       The real thiscall target returns with RET 4.  When ECX is NULL and
       we synthesize a false return, discard that argument too or the SEH
       frame stays shifted by one DWORD and eventually RETs to FFFFFFFF. */
    add esp,4
    xor eax,eax
    jmp dword ptr [g_m108_cont]
m108_call_orig:
    call dword ptr [g_m108_orig_target]
    jmp dword ptr [g_m108_cont]
}}
__declspec(naked) static void m108_false_wrap(void){__asm{
    pushfd
    pushad
    mov eax,esp
    push eax
    call m108_false_log
    add esp,4
    popad
    popfd
    mov esi,dword ptr ds:[0249E24Ch]
    push 011E287Ah
    ret
}}
static void install_m108_callsite(void){
    BYTE*exe,*p;DWORD old,tmp,i,target;LONG rel;static const BYTE sig[5]={0xE8,0xF4,0xF1,0xFB,0xFF};
    if(g_m108_call_inst)return;g_m108_call_inst=1;exe=(BYTE*)find_module("Shadowrun.exe");
    if(!exe){append_line("M108CALL exe missing");return;}p=exe+0x282867;
    for(i=0;i<5;i++)if(p[i]!=sig[i]){append_line("M108CALL 11E2867 mismatch; not installed");return;}
    rel=*(LONG*)(p+1);target=(DWORD)(ULONG_PTR)(p+5)+rel;
    {
        DWORD expected=(DWORD)(ULONG_PTR)(exe+0x241A60);
        if(target!=expected){
            char n[16];
            append_text("M108CALL target mismatch actual=");u32hex(n,target);append_text(n);
            append_text(" expected=");u32hex(n,expected);append_line(n);
            return;
        }
    }
    g_m108_orig_target=target;
    g_m108_cont=(DWORD)(ULONG_PTR)(p+5);
    for(i=0;i<24;i++)g_m108_code[i]=*(DWORD*)(p+5+i*4);
    g_m108_code_valid=1;
    if(!pVirtualProtect(p,5,0x40,&old)){append_line("M108CALL VirtualProtect failed");return;}
    p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)m108_call_wrap-(DWORD)(ULONG_PTR)(p+5);
    pVirtualProtect(p,5,old,&tmp);append_line("M117NULL stack-correct ECX-null false path installed 11E2867");
}
static void install_m108_false_site(void){
    BYTE*exe,*p;DWORD old,tmp,i;static const BYTE sig[6]={0x8B,0x35,0x4C,0xE2,0x49,0x02};
    if(g_m108_false_inst)return;g_m108_false_inst=1;exe=(BYTE*)find_module("Shadowrun.exe");
    if(!exe){append_line("M108FALSE exe missing");return;}p=exe+0x282874;
    for(i=0;i<6;i++)if(p[i]!=sig[i]){append_line("M108FALSE 11E2874 mismatch; not installed");return;}
    if(!pVirtualProtect(p,6,0x40,&old)){append_line("M108FALSE VirtualProtect failed");return;}
    p[0]=0xE9;*(DWORD*)(p+1)=(DWORD)(ULONG_PTR)m108_false_wrap-(DWORD)(ULONG_PTR)(p+5);p[5]=0x90;
    pVirtualProtect(p,6,old,&tmp);append_line("M108FALSE fallback-entry observer installed 11E2874");
}



/* M101: exception-localization only. The protocol behavior is identical to
   selector100. This records fatal-looking first-chance exceptions before the
   game/OS tears the process down, plus metadata for the last inbound packet. */
typedef struct M101_EXCEPTION_RECORD {
    DWORD code,flags;
    struct M101_EXCEPTION_RECORD *nested;
    void *address;
    DWORD count;
    ULONG_PTR info[15];
} M101_EXCEPTION_RECORD;
typedef struct { M101_EXCEPTION_RECORD *record; void *context; } M101_EXCEPTION_POINTERS;
typedef struct M103_CONTEXT32 {
    DWORD ContextFlags,Dr0,Dr1,Dr2,Dr3,Dr6,Dr7;
    DWORD FloatSave[28];
    DWORD SegGs,SegFs,SegEs,SegDs;
    DWORD Edi,Esi,Ebx,Edx,Ecx,Eax;
    DWORD Ebp,Eip,SegCs,EFlags,Esp,SegSs;
} M103_CONTEXT32;
/* M109: atomic execute-AV localizer.
   When control reaches an invalid execute target (especially FFFFFFFF), the
   exception context often preserves either:
   - an indirect CALL return address at [ESP], or
   - the bad RET target at [ESP-4].
   Capture both plus nearby game code in single-write lines so concurrent
   receive logging cannot shred the evidence. */
static char* m109_cat(char *p,const char *s){while(s&&*s)*p++=*s++;return p;}
static char* m109_hex(char *p,DWORD v){
    char n[16];u32hex(n,v);return m109_cat(p,n);
}
static void m109_atomic_line(const char *s){
    char b[900];DWORD i=0;
    if(!s)return;
    while(s[i] && i<896){b[i]=s[i];i++;}
    if(i<898){b[i++]='\r';b[i++]='\n';}
    b[i]=0;if(!SR_COMPACT_TRACE||trace_keep(s))trace_write(b);
}
static int m109_game_code(DWORD a){
    return a>=0x00F60000UL && a<0x02000000UL;
}
static void m109_exec_dump(M103_CONTEXT32 *c,DWORD code,DWORD addr,DWORD i0,DWORD i1){
    char b[900],*p=b;DWORD *sp,top=0,prev=0,i,q;
    if(!c)return;
    sp=(DWORD*)(ULONG_PTR)c->Esp;
    /* The stack is valid if the game got far enough to deliver an x86
       exception context. Keep reads tightly bounded around ESP. */
    top=sp?sp[0]:0;
    prev=sp?sp[-1]:0;

    p=m109_cat(p,"M109EXEC code=");p=m109_hex(p,code);
    p=m109_cat(p," addr=");p=m109_hex(p,addr);
    p=m109_cat(p," info0=");p=m109_hex(p,i0);
    p=m109_cat(p," info1=");p=m109_hex(p,i1);
    p=m109_cat(p," eip=");p=m109_hex(p,c->Eip);
    p=m109_cat(p," esp=");p=m109_hex(p,c->Esp);
    p=m109_cat(p," ebp=");p=m109_hex(p,c->Ebp);
    p=m109_cat(p," eax=");p=m109_hex(p,c->Eax);
    p=m109_cat(p," ebx=");p=m109_hex(p,c->Ebx);
    p=m109_cat(p," ecx=");p=m109_hex(p,c->Ecx);
    p=m109_cat(p," edx=");p=m109_hex(p,c->Edx);
    p=m109_cat(p," esi=");p=m109_hex(p,c->Esi);
    p=m109_cat(p," edi=");p=m109_hex(p,c->Edi);
    p=m109_cat(p," top=");p=m109_hex(p,top);
    p=m109_cat(p," prev=");p=m109_hex(p,prev);
    *p=0;m109_atomic_line(b);

    if(g_fov_installed){
        p=b;p=m109_cat(p,"FOV3 CRASH_STATE camera=");p=m109_hex(p,g_fov_camera);
        p=m109_cat(p," last=");p=m109_hex(p,g_fov_last_camera);
        p=m109_cat(p," scope=");p=m109_hex(p,g_fov_projection_scope);
        p=m109_cat(p," owner=");p=m109_hex(p,g_fov_owner);
        p=m109_cat(p," handle=");p=m109_hex(p,g_fov_handle);
        p=m109_cat(p," degrees=");p=m109_hex(p,(DWORD)g_fov_degrees);
        p=m109_cat(p," revision=");p=m109_hex(p,g_fov_revision);
        *p=0;m109_atomic_line(b);
    }

    p=b;p=m109_cat(p,"M109STACK");
    if(sp){for(i=0;i<20;i++){p=m109_cat(p," ");p=m109_hex(p,sp[i]);}}
    *p=0;m109_atomic_line(b);

    /* If [ESP] is a game return address, an indirect CALL probably caused
       the execute AV. Dump the 32 bytes immediately before and after it. */
    if(m109_game_code(top) && top>=0x20){
        DWORD *cp=(DWORD*)(ULONG_PTR)(top-0x20);
        p=b;p=m109_cat(p,"M109TOPCODE ret=");p=m109_hex(p,top);
        p=m109_cat(p," base=");p=m109_hex(p,top-0x20);
        for(i=0;i<16;i++){p=m109_cat(p," ");p=m109_hex(p,cp[i]);}
        *p=0;m109_atomic_line(b);
    }else{
        p=b;p=m109_cat(p,"M109TOPCODE ret=");p=m109_hex(p,top);
        p=m109_cat(p," unavailable");*p=0;m109_atomic_line(b);
    }

    /* A RET-to-bad-target leaves the consumed target immediately below ESP.
       Also dump code around the first few stack entries that look like game
       return addresses, which gives us a shallow crash backtrace. */
    for(q=0;q<6 && sp;q++){
        DWORD cand=sp[q];
        if(m109_game_code(cand) && cand>=0x10){
            DWORD *cp=(DWORD*)(ULONG_PTR)(cand-0x10);
            p=b;p=m109_cat(p,"M109CAND slot=");p=m109_hex(p,q);
            p=m109_cat(p," ret=");p=m109_hex(p,cand);
            p=m109_cat(p," code=");
            for(i=0;i<8;i++){p=m109_cat(p," ");p=m109_hex(p,cp[i]);}
            *p=0;m109_atomic_line(b);
        }
    }
}


/* M110: localize the downstream execute-to-FFFFFFFF fault.
   109 established that 0x011AB42E is a real return address immediately after
   `call edx` at 0x011AB42C. 110 records the virtual receiver/vtable/target
   before that call chain starts, and expands the execute-AV backtrace. */
#define M110_RING 16
typedef struct {
    DWORD seq,esi,vt,target,ebx,arg,esp,eax,ecx,edx,edi,ebp;
    DWORD pre[8];
} M110_VCALL_ROW;
static volatile M110_VCALL_ROW g_m110_ring[M110_RING];
static volatile DWORD g_m110_hits=0,g_m110_inst=0;

static int m110_code_addr(DWORD a){
    return a>=0x01000000UL && a<0x01300000UL;
}
static void m110_vcall_cap(DWORD *fr){
    DWORD seq,idx,esi=0,vt=0,target=0,ebx=0,arg=0,i;
    DWORD *entry_sp=0; M110_VCALL_ROW *r;
    if(!fr)return;
    seq=g_m110_hits++;
    idx=seq&(M110_RING-1);
    r=(M110_VCALL_ROW*)&g_m110_ring[idx];
    r->seq=seq;
    r->edi=fr[0];r->esi=fr[1];r->ebp=fr[2];
    entry_sp=(DWORD*)(ULONG_PTR)(fr[3]+4);
    r->esp=(DWORD)(ULONG_PTR)entry_sp;
    r->ebx=fr[4];r->edx=fr[5];r->ecx=fr[6];r->eax=fr[7];
    esi=r->esi; ebx=r->ebx;
    if(esi){
        vt=*(DWORD*)(ULONG_PTR)esi;
        if(vt)target=*(DWORD*)(ULONG_PTR)(vt+0x10);
    }
    if(ebx)arg=*(DWORD*)(ULONG_PTR)(ebx+0xE28);
    r->vt=vt;r->target=target;r->arg=arg;
    for(i=0;i<8;i++)r->pre[i]=0;
    if(m110_code_addr(target) && target>=0x10){
        DWORD *cp=(DWORD*)(ULONG_PTR)(target-0x10);
        for(i=0;i<8;i++)r->pre[i]=cp[i];
    }
}
__declspec(naked) static void m110_vcall_wrap(void){__asm{
    pushfd
    pushad
    mov eax,esp
    push eax
    call m110_vcall_cap
    add esp,4
    popad
    popfd
    mov edx,dword ptr [esi]
    mov eax,dword ptr [ebx+0E28h]
    push 011AB426h
    ret
}}
static void install_m110_vcall(void){
    BYTE*exe,*q;DWORD old,tmp,i;
    static const BYTE sig[8]={0x8B,0x16,0x8B,0x83,0x28,0x0E,0x00,0x00};
    if(g_m110_inst)return;g_m110_inst=1;
    exe=(BYTE*)find_module("Shadowrun.exe");
    if(!exe){append_line("M110VCALL exe missing");return;}
    q=exe+0x24B41E;
    for(i=0;i<8;i++)if(q[i]!=sig[i]){append_line("M110VCALL 11AB41E mismatch; not installed");return;}
    if(!pVirtualProtect(q,8,0x40,&old)){append_line("M110VCALL VirtualProtect failed");return;}
    q[0]=0xE9;*(DWORD*)(q+1)=(DWORD)(ULONG_PTR)m110_vcall_wrap-(DWORD)(ULONG_PTR)(q+5);
    q[5]=0x90;q[6]=0x90;q[7]=0x90;
    pVirtualProtect(q,8,old,&tmp);
    append_line("M110VCALL outer virtual-call observer installed 11AB41E -> call 11AB42C");
}
static void m110_exec_extra(M103_CONTEXT32 *c){
    char b[900],*p=b;DWORD *sp,prev=0,i,q,total,start;
    if(!c)return;
    sp=(DWORD*)(ULONG_PTR)c->Esp;
    prev=sp?sp[-1]:0;

    if(m110_code_addr(prev) && prev>=0x20){
        DWORD *cp=(DWORD*)(ULONG_PTR)(prev-0x20);
        p=b;p=m109_cat(p,"M110PREV ret=");p=m109_hex(p,prev);
        p=m109_cat(p," base=");p=m109_hex(p,prev-0x20);
        for(i=0;i<16;i++){p=m109_cat(p," ");p=m109_hex(p,cp[i]);}
        *p=0;m109_atomic_line(b);
    }else{
        p=b;p=m109_cat(p,"M110PREV ret=");p=m109_hex(p,prev);
        p=m109_cat(p," unavailable");*p=0;m109_atomic_line(b);
    }

    if(sp){
        for(q=0;q<20;q++){
            DWORD cand=sp[q];
            if(m110_code_addr(cand) && cand>=0x10){
                DWORD *cp=(DWORD*)(ULONG_PTR)(cand-0x10);
                p=b;p=m109_cat(p,"M110BT slot=");p=m109_hex(p,q);
                p=m109_cat(p," ret=");p=m109_hex(p,cand);
                p=m109_cat(p," code=");
                for(i=0;i<8;i++){p=m109_cat(p," ");p=m109_hex(p,cp[i]);}
                *p=0;m109_atomic_line(b);
            }
        }
    }

    total=g_m110_hits;
    start=(total>M110_RING)?(total-M110_RING):0;
    for(q=start;q<total;q++){
        M110_VCALL_ROW *r=(M110_VCALL_ROW*)&g_m110_ring[q&(M110_RING-1)];
        if(r->seq!=q)continue;
        p=b;p=m109_cat(p,"M110VCALL seq=");p=m109_hex(p,r->seq);
        p=m109_cat(p," esi=");p=m109_hex(p,r->esi);
        p=m109_cat(p," vt=");p=m109_hex(p,r->vt);
        p=m109_cat(p," target=");p=m109_hex(p,r->target);
        p=m109_cat(p," ebx=");p=m109_hex(p,r->ebx);
        p=m109_cat(p," argE28=");p=m109_hex(p,r->arg);
        p=m109_cat(p," esp=");p=m109_hex(p,r->esp);
        p=m109_cat(p," eax=");p=m109_hex(p,r->eax);
        p=m109_cat(p," ecx=");p=m109_hex(p,r->ecx);
        p=m109_cat(p," edx=");p=m109_hex(p,r->edx);
        p=m109_cat(p," edi=");p=m109_hex(p,r->edi);
        p=m109_cat(p," ebp=");p=m109_hex(p,r->ebp);
        *p=0;m109_atomic_line(b);
        if(m110_code_addr(r->target)){
            p=b;p=m109_cat(p,"M110TARGET seq=");p=m109_hex(p,r->seq);
            p=m109_cat(p," base=");p=m109_hex(p,r->target-0x10);
            for(i=0;i<8;i++){p=m109_cat(p," ");p=m109_hex(p,r->pre[i]);}
            *p=0;m109_atomic_line(b);
        }
    }
}


/* M111: trace the value that feeds ECX into 0x011E2830.
   M110 proved the outlier virtual target is 0x011FE160. That method calls
   helper 0x014C9846 with five stack arguments, then executes:
       add esp,14h
       push esi
       mov ecx,eax
       call 011E2830
   Therefore EAX immediately after 0x014C9846 is the exact upstream value
   passed as ECX into the routine containing the M108 null site. */
static volatile DWORD g_m111_hits=0,g_m111_inst=0,g_m111_dumped=0;

static void m111_emit_code(const char *tag,DWORD base,DWORD count){
    char b[900],*p=b;DWORD i,*cp;
    if(!base||!count)return;
    cp=(DWORD*)(ULONG_PTR)base;
    p=m109_cat(p,tag);p=m109_cat(p," base=");p=m109_hex(p,base);
    for(i=0;i<count;i++){p=m109_cat(p," ");p=m109_hex(p,cp[i]);}
    *p=0;m109_atomic_line(b);
}
static void m111_post_helper_cap(DWORD *fr){
    char b[900],*p=b;DWORD *sp=0,seq,retv=0,esi=0,outer=0,field30=0;
    DWORD a0=0,a1=0,a2=0,a3=0,a4=0,oldesi=0,outerret=0;
    BYTE *exe;
    if(!fr)return;
    seq=g_m111_hits++;
    retv=fr[7]; /* EAX returned by 0x014C9846 */
    esi=fr[1];
    sp=(DWORD*)(ULONG_PTR)fr[3];
    if(sp){
        a0=sp[0];a1=sp[1];a2=sp[2];a3=sp[3];a4=sp[4];
        oldesi=sp[5];outerret=sp[6];outer=sp[7];
        if(outer)field30=*(DWORD*)(ULONG_PTR)(outer+0x30);
    }
    p=m109_cat(p,"M111HELPRET seq=");p=m109_hex(p,seq);
    p=m109_cat(p," eax=");p=m109_hex(p,retv);
    p=m109_cat(p," inner_ecx=");p=m109_hex(p,retv);
    p=m109_cat(p," receiver_esi=");p=m109_hex(p,esi);
    p=m109_cat(p," outer_arg=");p=m109_hex(p,outer);
    p=m109_cat(p," outer_arg30=");p=m109_hex(p,field30);
    p=m109_cat(p," outer_ret=");p=m109_hex(p,outerret);
    *p=0;m109_atomic_line(b);

    p=b;p=m109_cat(p,"M111ARGS seq=");p=m109_hex(p,seq);
    p=m109_cat(p," a0=");p=m109_hex(p,a0);
    p=m109_cat(p," a1=");p=m109_hex(p,a1);
    p=m109_cat(p," a2=");p=m109_hex(p,a2);
    p=m109_cat(p," a3=");p=m109_hex(p,a3);
    p=m109_cat(p," a4=");p=m109_hex(p,a4);
    p=m109_cat(p," saved_esi=");p=m109_hex(p,oldesi);
    p=m109_cat(p," esp=");p=m109_hex(p,(DWORD)(ULONG_PTR)sp);
    *p=0;m109_atomic_line(b);

    if(!g_m111_dumped){
        g_m111_dumped=1;
        exe=(BYTE*)find_module("Shadowrun.exe");
        if(exe){
            /* 64 bytes from helper entry and 96 bytes from the inner routine. */
            m111_emit_code("M111HELPERCODE0",(DWORD)(ULONG_PTR)(exe+0x569846),16);
            m111_emit_code("M111INNERCODE0",(DWORD)(ULONG_PTR)(exe+0x282830),16);
            m111_emit_code("M111INNERCODE1",(DWORD)(ULONG_PTR)(exe+0x282870),8);
        }
    }
}
__declspec(naked) static void m111_post_helper_wrap(void){__asm{
    pushfd
    pushad
    mov eax,esp
    push eax
    call m111_post_helper_cap
    add esp,4
    popad
    popfd
    add esp,14h
    push esi
    mov ecx,eax
    push 011FE184h
    ret
}}
static void install_m111_post_helper(void){
    BYTE*exe,*q;DWORD old,tmp,i;
    static const BYTE sig[6]={0x83,0xC4,0x14,0x56,0x8B,0xC8};
    if(g_m111_inst)return;g_m111_inst=1;
    exe=(BYTE*)find_module("Shadowrun.exe");
    if(!exe){append_line("M111POST helper-return observer exe missing");return;}
    q=exe+0x29E17E;
    for(i=0;i<6;i++)if(q[i]!=sig[i]){append_line("M111POST 11FE17E mismatch; not installed");return;}
    if(!pVirtualProtect(q,6,0x40,&old)){append_line("M111POST VirtualProtect failed");return;}
    q[0]=0xE9;*(DWORD*)(q+1)=(DWORD)(ULONG_PTR)m111_post_helper_wrap-(DWORD)(ULONG_PTR)(q+5);q[5]=0x90;
    pVirtualProtect(q,6,old,&tmp);
    append_line("M111POST helper-return observer installed 11FE17E -> feeds ECX at 11FE182");
}




#include "diagnostic119.inc"
#include "diagnostic211.inc"
#include "diagnostic212.inc"
#include "callback120.inc"
#include "client121.inc"
#include "snapshot123.inc"
#include "cast124.inc"
#include "upcast127.inc"

typedef LONG (STDCALL *M101_VEH)(M101_EXCEPTION_POINTERS*);
typedef void* (STDCALL *M101_ADD_VEH)(DWORD,M101_VEH);
static volatile DWORD g_m101_exc_guard;
static volatile DWORD g_m101_exc_logged;
/* Preserve standalone AV crash snapshots after retiring player gameplay traces. */
static LONG STDCALL m101_exception(M101_EXCEPTION_POINTERS *ep){
    if(!ep||!ep->record||ep->record->code!=0xC0000005UL||!ep->context||g_m101_exc_logged>=12)return 0;
    if(__sync_lock_test_and_set(&g_m101_exc_guard,1))return 0;
    ++g_m101_exc_logged;
    m123_snapshot((M103_CONTEXT32*)ep->context,ep->record->code,
        ep->record->count>0?(DWORD)ep->record->info[0]:0,
        ep->record->count>1?(DWORD)ep->record->info[1]:0);
    __sync_lock_release(&g_m101_exc_guard);return 0;
}
static void install_m101_exception(void){
    HMODULE k; M101_ADD_VEH add; void *h;
    if(!pGetProcAddress && !init_kernel()){append_line("M101EXC kernel init failed");return;}
    k=find_module("kernel32.dll");
    add=k?(M101_ADD_VEH)pGetProcAddress(k,"AddVectoredExceptionHandler"):0;
    if(!add){append_line("M101EXC AddVectoredExceptionHandler unavailable");return;}
    h=add(1,m101_exception);
    if(h)append_line("M101EXC vectored exception recorder installed");
    else append_line("M101EXC vectored exception recorder install failed");
}



/* M112: corrected RTTI/dynamic-cast localizer.
   M111 proved EAX from the helper becomes ECX for 0x011E2830, but its
   argument logger used PUSHAD's saved ESP without compensating for PUSHFD.
   The real call target is 0x014E9846 (not 0x014C9846), and the five stack
   arguments exactly match MSVC __RTDynamicCast:
       (input, vfDelta, srcType, dstType, isReference)
   This pass logs the corrected arguments and recovers the dynamic type of
   input via vtable[-1] -> CompleteObjectLocator -> TypeDescriptor. */
static volatile DWORD g_m112_hits=0,g_m112_inst=0,g_m112_dumped=0;

static int m112_static_ptr(DWORD a){return a>=0x01000000UL && a<0x02000000UL;}
static void m112_type_name(DWORD td,char *out,DWORD cap){
    DWORD i; char *src;
    if(!out||cap<2){return;} out[0]=0;
    if(!m112_static_ptr(td) || !m112_static_ptr(td+8))return;
    src=(char*)(ULONG_PTR)(td+8);
    for(i=0;i+1<cap;i++){
        unsigned char c=(unsigned char)src[i];
        if(!c)break;
        if(c<0x20||c>0x7E)c='?';
        out[i]=(char)c;
    }
    out[i]=0;
}
static DWORD m112_dynamic_td(DWORD obj,DWORD *vtout,DWORD *colout){
    DWORD vt=0,col=0,td=0;
    if(vtout)*vtout=0;if(colout)*colout=0;
    if(!obj)return 0;
    vt=*(DWORD*)(ULONG_PTR)obj;
    if(vtout)*vtout=vt;
    if(!m112_static_ptr(vt)||vt<4)return 0;
    col=*(DWORD*)(ULONG_PTR)(vt-4);
    if(colout)*colout=col;
    if(!m112_static_ptr(col)||!m112_static_ptr(col+0x0C))return 0;
    td=*(DWORD*)(ULONG_PTR)(col+0x0C);
    if(!m112_static_ptr(td))return 0;
    return td;
}
static void m112_post_helper_cap(DWORD *fr){
    char b[900],*p=b,srcname[96],dstname[96],dynname[96],recvname[96],outername[96],globname[96];
    DWORD *sp=0,seq,retv,esi,input=0,vfdelta=0,srctd=0,dsttd=0,isref=0;
    DWORD savedesi=0,outerret=0,outerarg=0,vt=0,col=0,dyntd=0;
    DWORD recvt=0,recvcol=0,recvtd=0,outervt=0,outercol=0,outertd=0,glob=0,globvt=0,globcol=0,globtd=0;
    DWORD st=0,status=0,af8=0,e28=0,b04=0,ca8=0;
    BYTE *exe;
    if(!fr)return;
    seq=g_m112_hits++;
    retv=fr[7]; esi=fr[1];
    /* PUSHFD happened before PUSHAD, so +4 reaches the true post-call ESP. */
    sp=(DWORD*)(ULONG_PTR)(fr[3]+4);
    if(sp){
        input=sp[0];vfdelta=sp[1];srctd=sp[2];dsttd=sp[3];isref=sp[4];
        savedesi=sp[5];outerret=sp[6];outerarg=sp[7];
    }
    srcname[0]=dstname[0]=dynname[0]=recvname[0]=outername[0]=globname[0]=0;
    m112_type_name(srctd,srcname,sizeof(srcname));
    m112_type_name(dsttd,dstname,sizeof(dstname));
    if(input){
        dyntd=m112_dynamic_td(input,&vt,&col);
        m112_type_name(dyntd,dynname,sizeof(dynname));
        st=*(DWORD*)(ULONG_PTR)(input+0x68);
        status=*(DWORD*)(ULONG_PTR)(input+0x80);
        af8=*(DWORD*)(ULONG_PTR)(input+0xAF8);
        e28=*(DWORD*)(ULONG_PTR)(input+0xE28);
        b04=*(DWORD*)(ULONG_PTR)(input+0xB04);
        ca8=*(DWORD*)(ULONG_PTR)(input+0xCA8);
    }
    p=m109_cat(p,"M112CAST seq=");p=m109_hex(p,seq);
    p=m109_cat(p," input=");p=m109_hex(p,input);
    p=m109_cat(p," ret=");p=m109_hex(p,retv);
    p=m109_cat(p," vfdelta=");p=m109_hex(p,vfdelta);
    p=m109_cat(p," srcTD=");p=m109_hex(p,srctd);
    p=m109_cat(p," dstTD=");p=m109_hex(p,dsttd);
    p=m109_cat(p," isref=");p=m109_hex(p,isref);
    p=m109_cat(p," receiver=");p=m109_hex(p,esi);
    p=m109_cat(p," outerret=");p=m109_hex(p,outerret);
    p=m109_cat(p," outerarg=");p=m109_hex(p,outerarg);
    *p=0;m109_atomic_line(b);

    p=b;p=m109_cat(p,"M112TYPE seq=");p=m109_hex(p,seq);
    p=m109_cat(p," src=");p=m109_cat(p,srcname[0]?srcname:"<none>");
    p=m109_cat(p," dst=");p=m109_cat(p,dstname[0]?dstname:"<none>");
    p=m109_cat(p," dynTD=");p=m109_hex(p,dyntd);
    p=m109_cat(p," dyn=");p=m109_cat(p,dynname[0]?dynname:"<none>");
    p=m109_cat(p," vt=");p=m109_hex(p,vt);
    p=m109_cat(p," col=");p=m109_hex(p,col);
    *p=0;m109_atomic_line(b);

    p=b;p=m109_cat(p,"M112MGR seq=");p=m109_hex(p,seq);
    p=m109_cat(p," state=");p=m109_hex(p,st);
    p=m109_cat(p," status=");p=m109_hex(p,status);
    p=m109_cat(p," AF8=");p=m109_hex(p,af8);
    p=m109_cat(p," E28=");p=m109_hex(p,e28);
    p=m109_cat(p," B04=");p=m109_hex(p,b04);
    p=m109_cat(p," CA8=");p=m109_hex(p,ca8);
    p=m109_cat(p," savedESI=");p=m109_hex(p,savedesi);
    *p=0;m109_atomic_line(b);

    /* M113: identify the callback receiver and E28 context class, and
       correlate the null cast with the global fallback GameConnection slot. */
    if(esi){
        recvtd=m112_dynamic_td(esi,&recvt,&recvcol);
        m112_type_name(recvtd,recvname,sizeof(recvname));
    }
    if(outerarg){
        outertd=m112_dynamic_td(outerarg,&outervt,&outercol);
        m112_type_name(outertd,outername,sizeof(outername));
    }
    glob=*(DWORD*)(ULONG_PTR)0x0249E24CUL;
    if(glob){
        globtd=m112_dynamic_td(glob,&globvt,&globcol);
        m112_type_name(globtd,globname,sizeof(globname));
    }
    p=b;p=m109_cat(p,"M113CTX seq=");p=m109_hex(p,seq);
    p=m109_cat(p," receiver=");p=m109_hex(p,esi);
    p=m109_cat(p," recvVT=");p=m109_hex(p,recvt);
    p=m109_cat(p," recvType=");p=m109_cat(p,recvname[0]?recvname:"<none>");
    p=m109_cat(p," outerarg=");p=m109_hex(p,outerarg);
    p=m109_cat(p," outerVT=");p=m109_hex(p,outervt);
    p=m109_cat(p," outerType=");p=m109_cat(p,outername[0]?outername:"<none>");
    p=m109_cat(p," global=");p=m109_hex(p,glob);
    p=m109_cat(p," globalVT=");p=m109_hex(p,globvt);
    p=m109_cat(p," globalType=");p=m109_cat(p,globname[0]?globname:"<none>");
    *p=0;m109_atomic_line(b);

    if(!g_m112_dumped){
        g_m112_dumped=1;
        exe=(BYTE*)find_module("Shadowrun.exe");
        if(exe){
            /* Actual target: runtime 0x014E9846 = module RVA 0x589846. */
            m111_emit_code("M112RTDYN0",(DWORD)(ULONG_PTR)(exe+0x589846),16);
            m111_emit_code("M112RTDYN1",(DWORD)(ULONG_PTR)(exe+0x589886),16);
        }
    }
}
__declspec(naked) static void m112_post_helper_wrap(void){__asm{
    pushfd
    pushad
    mov eax,esp
    push eax
    call m112_post_helper_cap
    add esp,4
    popad
    popfd
    add esp,14h
    push esi
    mov ecx,eax
    push 011FE184h
    ret
}}
static void install_m112_post_helper(void){
    BYTE*exe,*q;DWORD old,tmp,i;
    static const BYTE sig[6]={0x83,0xC4,0x14,0x56,0x8B,0xC8};
    if(g_m112_inst)return;g_m112_inst=1;
    exe=(BYTE*)find_module("Shadowrun.exe");
    if(!exe){append_line("M112POST exe missing");return;}
    q=exe+0x29E17E;
    for(i=0;i<6;i++)if(q[i]!=sig[i]){append_line("M112POST 11FE17E mismatch; not installed");return;}
    if(!pVirtualProtect(q,6,0x40,&old)){append_line("M112POST VirtualProtect failed");return;}
    q[0]=0xE9;*(DWORD*)(q+1)=(DWORD)(ULONG_PTR)m112_post_helper_wrap-(DWORD)(ULONG_PTR)(q+5);q[5]=0x90;
    pVirtualProtect(q,6,old,&tmp);
    append_line("M112POST corrected __RTDynamicCast RTTI observer installed 11FE17E");
}


/* M113: observe the null-cast fallback rather than bypassing it.
   0x011E287E calls 0x00FD1D60 when global 0x0249E24C is NULL, then the
   original code reloads that global at 0x011E2883. Hook the reload so we can
   see the helper return value and whether the global was populated. */
static volatile DWORD g_m113_fret_hits=0,g_m113_fret_inst=0,g_m113_fret_dumped=0;
static void m113_fallback_ret_cap(DWORD *fr){
    char b[900],*p=b,globname[96];
    DWORD eax=0,ecx=0,edx=0,esi=0,edi=0,ebx=0,glob=0,vt=0,col=0,td=0,seq;
    BYTE *exe;
    if(!fr)return;
    edi=fr[0];esi=fr[1];ebx=fr[4];edx=fr[5];ecx=fr[6];eax=fr[7];
    seq=g_m113_fret_hits++;
    glob=*(DWORD*)(ULONG_PTR)0x0249E24CUL;
    globname[0]=0;
    if(glob){
        td=m112_dynamic_td(glob,&vt,&col);
        m112_type_name(td,globname,sizeof(globname));
    }
    p=m109_cat(p,"M113FALLBACKRET seq=");p=m109_hex(p,seq);
    p=m109_cat(p," eax=");p=m109_hex(p,eax);
    p=m109_cat(p," global_249E24C=");p=m109_hex(p,glob);
    p=m109_cat(p," globalVT=");p=m109_hex(p,vt);
    p=m109_cat(p," globalType=");p=m109_cat(p,globname[0]?globname:"<none>");
    p=m109_cat(p," ebx=");p=m109_hex(p,ebx);
    p=m109_cat(p," ecx=");p=m109_hex(p,ecx);
    p=m109_cat(p," edx=");p=m109_hex(p,edx);
    p=m109_cat(p," esi=");p=m109_hex(p,esi);
    p=m109_cat(p," edi=");p=m109_hex(p,edi);
    *p=0;m109_atomic_line(b);
    if(!g_m113_fret_dumped){
        g_m113_fret_dumped=1;
        exe=(BYTE*)find_module("Shadowrun.exe");
        if(exe){
            m111_emit_code("M113FHELP0",(DWORD)(ULONG_PTR)(exe+0x071D60),16);
            m111_emit_code("M113FHELP1",(DWORD)(ULONG_PTR)(exe+0x071DA0),16);
            m111_emit_code("M113DISP0",(DWORD)(ULONG_PTR)(exe+0x24B3E0),16);
            m111_emit_code("M113DISP1",(DWORD)(ULONG_PTR)(exe+0x24B420),16);
            m111_emit_code("M113DISP2",(DWORD)(ULONG_PTR)(exe+0x24B460),16);
        }
    }
}
__declspec(naked) static void m113_fallback_ret_wrap(void){__asm{
    pushfd
    pushad
    mov eax,esp
    push eax
    call m113_fallback_ret_cap
    add esp,4
    popad
    popfd
    mov esi,dword ptr ds:[0249E24Ch]
    push 011E2889h
    ret
}}
static void install_m113_fallback_ret(void){
    BYTE*exe,*q;DWORD old,tmp,i;
    static const BYTE sig[6]={0x8B,0x35,0x4C,0xE2,0x49,0x02};
    if(g_m113_fret_inst)return;g_m113_fret_inst=1;
    exe=(BYTE*)find_module("Shadowrun.exe");
    if(!exe){append_line("M113FALLBACKRET exe missing");return;}
    q=exe+0x282883;
    for(i=0;i<6;i++)if(q[i]!=sig[i]){append_line("M113FALLBACKRET 11E2883 mismatch; not installed");return;}
    if(!pVirtualProtect(q,6,0x40,&old)){append_line("M113FALLBACKRET VirtualProtect failed");return;}
    q[0]=0xE9;*(DWORD*)(q+1)=(DWORD)(ULONG_PTR)m113_fallback_ret_wrap-(DWORD)(ULONG_PTR)(q+5);q[5]=0x90;
    pVirtualProtect(q,6,old,&tmp);
    append_line("M113FALLBACKRET post-00FD1D60 global observer installed 11E2883");
}



/* M114: prove the full static fallback initialization sequence and dump the
   continuation beyond 0x011E28CB. M113 observed immediately after the lock
   helper (0x00FD1D60), where the global is expected to still be NULL. The
   original code then constructs the static object at 0x0249E23C, stores it
   into 0x0249E24C, calls the unlock helper 0x00FD1D80, and continues at
   0x011E28CB. Hook the unlock CALL itself so we can observe the exact state
   only after it has returned, without guessing the instruction at 28CB. */
static volatile DWORD g_m114_post_hits=0,g_m114_call_inst=0,g_m114_dumped=0;
static DWORD g_m114_unlock_target=0;

static void m114_postunlock_cap(DWORD *fr){
    char b[900],*p=b,globname[96];
    DWORD seq,eax=0,ebx=0,ecx=0,edx=0,esi=0,edi=0,glob=0,vt=0,col=0,td=0,i;
    DWORD *obj=(DWORD*)(ULONG_PTR)0x0249E23CUL;
    BYTE *exe;
    if(!fr)return;
    edi=fr[0];esi=fr[1];ebx=fr[4];edx=fr[5];ecx=fr[6];eax=fr[7];
    seq=g_m114_post_hits++;
    glob=*(DWORD*)(ULONG_PTR)0x0249E24CUL;
    globname[0]=0;
    if(glob){td=m112_dynamic_td(glob,&vt,&col);m112_type_name(td,globname,sizeof(globname));}
    p=m109_cat(p,"M114POSTUNLOCK seq=");p=m109_hex(p,seq);
    p=m109_cat(p," eax=");p=m109_hex(p,eax);
    p=m109_cat(p," global_249E24C=");p=m109_hex(p,glob);
    p=m109_cat(p," static_base=");p=m109_hex(p,0x0249E23CUL);
    p=m109_cat(p," globalVT=");p=m109_hex(p,vt);
    p=m109_cat(p," globalType=");p=m109_cat(p,globname[0]?globname:"<none>");
    p=m109_cat(p," ebx=");p=m109_hex(p,ebx);
    p=m109_cat(p," ecx=");p=m109_hex(p,ecx);
    p=m109_cat(p," edx=");p=m109_hex(p,edx);
    p=m109_cat(p," esi=");p=m109_hex(p,esi);
    p=m109_cat(p," edi=");p=m109_hex(p,edi);
    *p=0;m109_atomic_line(b);

    p=b;p=m109_cat(p,"M114STATIC seq=");p=m109_hex(p,seq);
    for(i=0;i<8;i++){p=m109_cat(p," ");p=m109_hex(p,obj[i]);}
    *p=0;m109_atomic_line(b);

    {
        DWORD head=0,local4=0,head6c=0; BYTE f9=0,fa=0,fb=0;
        if(glob){
            head=*(DWORD*)(ULONG_PTR)glob;
            local4=*(DWORD*)(ULONG_PTR)(glob+4);
            if(head){
                f9=*(BYTE*)(ULONG_PTR)(head+9);
                fa=*(BYTE*)(ULONG_PTR)(head+10);
                fb=*(BYTE*)(ULONG_PTR)(head+11);
                head6c=*(DWORD*)(ULONG_PTR)(head+0x6C);
            }
        }
        p=b;p=m109_cat(p,"M115BRANCH seq=");p=m109_hex(p,seq);
        p=m109_cat(p," glob=");p=m109_hex(p,glob);
        p=m109_cat(p," head=");p=m109_hex(p,head);
        p=m109_cat(p," local4=");p=m109_hex(p,local4);
        p=m109_cat(p," f9=");p=m109_hex(p,(DWORD)f9);
        p=m109_cat(p," fa=");p=m109_hex(p,(DWORD)fa);
        p=m109_cat(p," fb=");p=m109_hex(p,(DWORD)fb);
        p=m109_cat(p," head6c=");p=m109_hex(p,head6c);
        if(!f9 && !fa && !fb) p=m109_cat(p," path=11E2BF9(flags-zero)");
        else if(local4 < head6c) p=m109_cat(p," path=11E2BF9(counter-lt)");
        else p=m109_cat(p," path=11E2BF0(push-1A9AD90)");
        *p=0;m109_atomic_line(b);
        if(head) m111_emit_code("M115HEAD",head,32);
    }

    if(!g_m114_dumped){
        g_m114_dumped=1;
        exe=(BYTE*)find_module("Shadowrun.exe");
        if(exe){
            m111_emit_code("M114CONT0",(DWORD)(ULONG_PTR)(exe+0x2828CB),16);
            m111_emit_code("M114CONT1",(DWORD)(ULONG_PTR)(exe+0x28290B),16);
            m111_emit_code("M114CONT2",(DWORD)(ULONG_PTR)(exe+0x28294B),16);
            m111_emit_code("M114CTOR0",(DWORD)(ULONG_PTR)(exe+0x073140),16);
            m111_emit_code("M114CTOR1",(DWORD)(ULONG_PTR)(exe+0x073180),16);
            m111_emit_code("M114TABLE",0x01A9ADDCUL,12);
            m111_emit_code("M115FAR0",(DWORD)(ULONG_PTR)(exe+0x282B80),32);
            m111_emit_code("M115FAR1",(DWORD)(ULONG_PTR)(exe+0x282C00),32);
            m111_emit_code("M115FAR2",(DWORD)(ULONG_PTR)(exe+0x282C80),32);
        }
    }
}

__declspec(naked) static void m114_unlock_call_wrap(void){__asm{
    call dword ptr [g_m114_unlock_target]
    pushfd
    pushad
    mov eax,esp
    push eax
    call m114_postunlock_cap
    add esp,4
    popad
    popfd
    push 011E28CBh
    ret
}}

static void install_m114_unlock_call(void){
    BYTE*exe,*q;DWORD old,tmp,i,target;LONG rel;
    static const BYTE sig[5]={0xE8,0xB5,0xF4,0xDE,0xFF};
    if(g_m114_call_inst)return;g_m114_call_inst=1;
    exe=(BYTE*)find_module("Shadowrun.exe");
    if(!exe){append_line("M114POSTUNLOCK exe missing");return;}
    q=exe+0x2828C6;
    for(i=0;i<5;i++)if(q[i]!=sig[i]){append_line("M114POSTUNLOCK 11E28C6 mismatch; not installed");return;}
    rel=*(LONG*)(q+1);target=(DWORD)(ULONG_PTR)(q+5)+rel;
    if(target!=0x00FD1D80UL){append_line("M114POSTUNLOCK target mismatch; not installed");return;}
    g_m114_unlock_target=target;
    if(!pVirtualProtect(q,5,0x40,&old)){append_line("M114POSTUNLOCK VirtualProtect failed");return;}
    q[0]=0xE9;*(DWORD*)(q+1)=(DWORD)(ULONG_PTR)m114_unlock_call_wrap-(DWORD)(ULONG_PTR)(q+5);
    pVirtualProtect(q,5,old,&tmp);
    append_line("M114POSTUNLOCK observer installed 11E28C6 -> 00FD1D80 -> 11E28CB");
}



/* M116: return-boundary localizer. M115 proved the zero-flags fallback branch
   targets 0x011E2BF9, which is only the cleanup/epilogue of 0x011E2830.
   The remaining execute AV therefore has to occur while returning through
       11E2C10 (ret 4) -> 11FE189 (pop esi; ret 4) -> 11AB42E.
   Observe all three boundaries without altering selector/packet/session state. */
static volatile DWORD g_m116_inner_inst=0,g_m116_mid_inst=0,g_m116_outer_inst=0;
static volatile DWORD g_m116_seq=0;

static void m116_bound_cap(DWORD stage,DWORD *fr){
    char b[700],*p=b; DWORD seq,origesp=0,i,v=0;
    if(!fr)return;
    seq=g_m116_seq++;
    /* pushfd precedes pushad: pushad's saved-ESP slot is fr[3] and points at
       the saved EFLAGS. Add four bytes to recover the wrapped instruction's
       original ESP. */
    origesp=fr[3]+4;
    p=m109_cat(p,"M116BOUND seq=");p=m109_hex(p,seq);
    p=m109_cat(p," stage=");p=m109_hex(p,stage);
    p=m109_cat(p," origesp=");p=m109_hex(p,origesp);
    p=m109_cat(p," eax=");p=m109_hex(p,fr[7]);
    p=m109_cat(p," ecx=");p=m109_hex(p,fr[6]);
    p=m109_cat(p," edx=");p=m109_hex(p,fr[5]);
    p=m109_cat(p," ebx=");p=m109_hex(p,fr[4]);
    p=m109_cat(p," ebp=");p=m109_hex(p,fr[2]);
    p=m109_cat(p," esi=");p=m109_hex(p,fr[1]);
    p=m109_cat(p," edi=");p=m109_hex(p,fr[0]);
    p=m109_cat(p," eflags=");p=m109_hex(p,fr[8]);
    for(i=0;i<8;i++){
        v=0;
        if(origesp) v=*(DWORD*)(ULONG_PTR)(origesp+i*4);
        p=m109_cat(p," s"); *p++=(char)('0'+i); *p++='='; p=m109_hex(p,v);
    }
    *p=0;m109_atomic_line(b);
}

__declspec(naked) static void m116_inner_ret_wrap(void){__asm{
    pushfd
    pushad
    mov eax,esp
    push eax
    push 1
    call m116_bound_cap
    add esp,8
    popad
    popfd
    ret 4
}}

__declspec(naked) static void m116_mid_ret_wrap(void){__asm{
    pushfd
    pushad
    mov eax,esp
    push eax
    push 2
    call m116_bound_cap
    add esp,8
    popad
    popfd
    pop esi
    ret 4
}}

__declspec(naked) static void m116_outer_resume_wrap(void){__asm{
    pushfd
    pushad
    mov eax,esp
    push eax
    push 3
    call m116_bound_cap
    add esp,8
    popad
    popfd
    test al,al
    jz m116_outer_false
    mov dword ptr [edi+10h],0
    push 011AB439h
    ret
m116_outer_false:
    push 011AB445h
    ret
}}

static void install_m116_boundaries(void){
    BYTE*exe,*q;DWORD old,tmp,i;
    static const BYTE sig_inner[5]={0xC2,0x04,0x00,0xCC,0xCC};
    static const BYTE sig_mid[5]={0x5E,0xC2,0x04,0x00,0xCC};
    static const BYTE sig_outer[11]={0x84,0xC0,0x74,0x13,0xC7,0x47,0x10,0x00,0x00,0x00,0x00};
    exe=(BYTE*)find_module("Shadowrun.exe");
    if(!exe){append_line("M116BOUND exe missing");return;}

    if(!g_m116_inner_inst){
        g_m116_inner_inst=1;q=exe+0x282C10;
        for(i=0;i<5;i++)if(q[i]!=sig_inner[i]){append_line("M116BOUND inner 11E2C10 mismatch; not installed");goto mid;}
        if(!pVirtualProtect(q,5,0x40,&old)){append_line("M116BOUND inner VirtualProtect failed");goto mid;}
        q[0]=0xE9;*(DWORD*)(q+1)=(DWORD)(ULONG_PTR)m116_inner_ret_wrap-(DWORD)(ULONG_PTR)(q+5);
        pVirtualProtect(q,5,old,&tmp);append_line("M116BOUND stage1 installed 11E2C10 ret4");
    }
mid:
    if(!g_m116_mid_inst){
        g_m116_mid_inst=1;q=exe+0x29E189;
        for(i=0;i<5;i++)if(q[i]!=sig_mid[i]){append_line("M116BOUND mid 11FE189 mismatch; not installed");goto outer;}
        if(!pVirtualProtect(q,5,0x40,&old)){append_line("M116BOUND mid VirtualProtect failed");goto outer;}
        q[0]=0xE9;*(DWORD*)(q+1)=(DWORD)(ULONG_PTR)m116_mid_ret_wrap-(DWORD)(ULONG_PTR)(q+5);
        pVirtualProtect(q,5,old,&tmp);append_line("M116BOUND stage2 installed 11FE189 pop-esi ret4");
    }
outer:
    if(!g_m116_outer_inst){
        g_m116_outer_inst=1;q=exe+0x24B42E;
        for(i=0;i<11;i++)if(q[i]!=sig_outer[i]){append_line("M116BOUND outer 11AB42E mismatch; not installed");return;}
        if(!pVirtualProtect(q,11,0x40,&old)){append_line("M116BOUND outer VirtualProtect failed");return;}
        q[0]=0xE9;*(DWORD*)(q+1)=(DWORD)(ULONG_PTR)m116_outer_resume_wrap-(DWORD)(ULONG_PTR)(q+5);
        for(i=5;i<11;i++)q[i]=0x90;
        pVirtualProtect(q,11,old,&tmp);append_line("M116BOUND stage3 installed 11AB42E test/branch replay");
    }
}



/* selector198.12: observation-only server-browser refresh diagnostics. */
static volatile DWORD g_m19812_dumped=0;
static DWORD m19812_tick(void){
    if(!pGetTickCount)init_kernel();
    return pGetTickCount?pGetTickCount():0;
}
static void m19812_log_tick(const char *what){
    char z[16];append_text("O206 ");append_text(what);append_text(" tick=");u32hex(z,m19812_tick());append_line(z);
}
static void m19812_dump_code(BYTE *exe,DWORD rva,DWORD bytes,const char *name){
    DWORD off=0;char z[16];
    if(!exe||!name)return;
    append_text("M19812CODE_BEGIN ");append_text(name);append_text(" RVA=");u32hex(z,rva);append_line(z);
    while(off<bytes){
        BYTE *q=exe+rva+off;DWORD d0=0,d1=0,d2=0,d3=0;
        if(off+4<=bytes)memcpy(&d0,q,4);
        if(off+8<=bytes)memcpy(&d1,q+4,4);
        if(off+12<=bytes)memcpy(&d2,q+8,4);
        if(off+16<=bytes)memcpy(&d3,q+12,4);
        append_text("M19812CODE rva=");u32hex(z,rva+off);append_text(z);append_text(" d=");
        u32hex(z,d0);append_text(z);append_text(" ");u32hex(z,d1);append_text(z);append_text(" ");
        u32hex(z,d2);append_text(z);append_text(" ");u32hex(z,d3);append_line(z);
        off+=16;
    }
    append_text("M19812CODE_END ");append_line(name);
}
static void m19812_dump_refresh_code_once(void){
    BYTE *exe;
    if(g_m19812_dumped)return;g_m19812_dumped=1;
    exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M19812 Shadowrun.exe missing");return;}
    /* Return address from XLocatorCreateServerEnumerator is RVA 0x432CE.
       XEnumerate browser caller returns at RVA 0x3EB9C.  Also capture both
       selector161 300000-ms timer sites and their surrounding title code. */
    m19812_dump_code(exe,0x00043180UL,0x00000380UL,"BROWSER_CREATEENUM_CALLER");
    m19812_dump_code(exe,0x0003EA80UL,0x00000280UL,"BROWSER_XENUM_CALLER");
    m19812_dump_code(exe,0x00260380UL,0x00000240UL,"LEGACY_REFRESH_TIMERS");
}
static void m19812_dump_ov(const char *stage,void *ov){
    static const char *lab[8]={" d0="," d1="," d2="," d3="," d4="," d5="," d6="," d7="};
    char z[16];DWORD *p=(DWORD*)ov;DWORD i;
    append_text("O206 OV ");append_text(stage?stage:"?");append_text(" ptr=");u32hex(z,(DWORD)(ULONG_PTR)ov);append_text(z);
    if(!p){append_line(" NULL");return;}
    for(i=0;i<8;i++){append_text(lab[i]);u32hex(z,p[i]);append_text(z);}append_line("");
}


/* selector198.13: locate the stock title's ~60-second browser refresh gate.
   Observation only: scan mapped PE sections for 60000-ms / 60.0-second
   constants, then report executable xrefs to those data constants. */
static volatile DWORD g_m19813_scanned=0;
static WORD m19813_rd16(const BYTE *p){return (WORD)((WORD)p[0]|((WORD)p[1]<<8));}
typedef struct { DWORD va; DWORD rva; DWORD kind; } M19813_CONST;
static M19813_CONST g_m19813_const[96];
static DWORD g_m19813_const_n=0;
static void m19813_log_window(BYTE *exe,DWORD rva,const char *tag){
    DWORD start=(rva>=0x10UL)?(rva-0x10UL):0,off;char z[16];
    append_text("M19813WIN ");append_text(tag?tag:"?");append_text(" xref_rva=");u32hex(z,rva);append_line(z);
    for(off=0;off<0x40UL;off+=16UL){
        BYTE *q=exe+start+off;DWORD a=0,b=0,c=0,d=0;
        memcpy(&a,q,4);memcpy(&b,q+4,4);memcpy(&c,q+8,4);memcpy(&d,q+12,4);
        append_text("M19813CODE rva=");u32hex(z,start+off);append_text(z);append_text(" d=");
        u32hex(z,a);append_text(z);append_text(" ");u32hex(z,b);append_text(z);append_text(" ");
        u32hex(z,c);append_text(z);append_text(" ");u32hex(z,d);append_line(z);
    }
}
static void m19813_add_const(DWORD va,DWORD rva,DWORD kind){
    DWORD i;
    for(i=0;i<g_m19813_const_n;i++)if(g_m19813_const[i].va==va&&g_m19813_const[i].kind==kind)return;
    if(g_m19813_const_n<96UL){g_m19813_const[g_m19813_const_n].va=va;g_m19813_const[g_m19813_const_n].rva=rva;g_m19813_const[g_m19813_const_n].kind=kind;g_m19813_const_n++;}
}
static void m19813_scan_60s_candidates_once(void){
    BYTE *exe,*nt,*opt,*sh;DWORD peoff,sizeimg,i,j,raw60000=0,xrefs=0,windows=0;WORD nsec,optsz;char z[16];
    if(g_m19813_scanned)return;g_m19813_scanned=1;
    exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M19813 Shadowrun.exe missing");return;}
    if(m19813_rd16(exe)!=0x5A4D){append_line("M19813 bad MZ");return;}
    peoff=rd32le(exe+0x3CUL);nt=exe+peoff;if(rd32le(nt)!=0x00004550UL){append_line("M19813 bad PE");return;}
    nsec=m19813_rd16(nt+6);optsz=m19813_rd16(nt+20);opt=nt+24;sizeimg=rd32le(opt+0x38UL);sh=opt+optsz;
    append_text("M19813SCAN image_size=");u32hex(z,sizeimg);append_text(z);append_text(" sections=");u32hex(z,nsec);append_line(z);
    for(i=0;i<(DWORD)nsec;i++){
        BYTE *h=sh+i*40UL;DWORD vrva=rd32le(h+12),vsz=rd32le(h+8),raw=rd32le(h+16),ch=rd32le(h+36),sz=vsz?vsz:raw;
        if(vrva>=sizeimg)continue;if(sz>sizeimg-vrva)sz=sizeimg-vrva;if(sz<4)continue;
        if(ch&0x20000000UL){
            BYTE *p=exe+vrva;
            for(j=0;j+4<=sz;j++)if(rd32le(p+j)==60000UL){
                raw60000++;append_text("M19813 IMM60000 rva=");u32hex(z,vrva+j);append_line(z);
                if(windows<12UL){m19813_log_window(exe,vrva+j,"IMM60000");windows++;}
            }
        }else if(ch&0x40000000UL){
            BYTE *p=exe+vrva;
            for(j=0;j+4<=sz;j++){
                DWORD v=rd32le(p+j);
                if(v==60000UL)m19813_add_const((DWORD)(ULONG_PTR)(p+j),vrva+j,1);
                if(v==0x42700000UL)m19813_add_const((DWORD)(ULONG_PTR)(p+j),vrva+j,2);
                if(j+8<=sz && v==0x00000000UL && rd32le(p+j+4)==0x404E0000UL)m19813_add_const((DWORD)(ULONG_PTR)(p+j),vrva+j,3);
            }
        }
    }
    for(i=0;i<g_m19813_const_n;i++){
        append_text("M19813 CONST kind=");u32hex(z,g_m19813_const[i].kind);append_text(z);append_text(" rva=");u32hex(z,g_m19813_const[i].rva);append_text(z);append_text(" va=");u32hex(z,g_m19813_const[i].va);append_line(z);
    }
    for(i=0;i<(DWORD)nsec;i++){
        BYTE *h=sh+i*40UL;DWORD vrva=rd32le(h+12),vsz=rd32le(h+8),raw=rd32le(h+16),ch=rd32le(h+36),sz=vsz?vsz:raw;
        if(!(ch&0x20000000UL)||vrva>=sizeimg)continue;if(sz>sizeimg-vrva)sz=sizeimg-vrva;if(sz<4)continue;
        {BYTE *p=exe+vrva;DWORD ci;
        for(j=0;j+4<=sz;j++){DWORD v=rd32le(p+j);
            for(ci=0;ci<g_m19813_const_n;ci++)if(v==g_m19813_const[ci].va){
                xrefs++;append_text("M19813 XREF kind=");u32hex(z,g_m19813_const[ci].kind);append_text(z);append_text(" const_rva=");u32hex(z,g_m19813_const[ci].rva);append_text(z);append_text(" code_rva=");u32hex(z,vrva+j);append_line(z);
                if(windows<24UL){m19813_log_window(exe,vrva+j,"XREF60");windows++;}
                break;
            }
        }}
    }
    append_text("M19813 SUMMARY raw60000=");u32hex(z,raw60000);append_text(z);append_text(" constants=");u32hex(z,g_m19813_const_n);append_text(z);append_text(" xrefs=");u32hex(z,xrefs);append_line(z);
}

/* selector198.14: experimental 2-second replacement for the title's only
   raw 60000-ms immediate. 198.12 measured a ~61s wait before the title
   creates a new locator enumerator, and 198.13 found this single integer
   60000-ms assignment. Patch only the MOV immediate, with an exact
   signature check, so the experiment is easy to revert. */
static volatile DWORD g_m19814_inst=0;
static void m19814_install(void){
    BYTE *exe,*q;DWORD oldp,tmp,i;
    static const BYTE sig[13]={0xB8,0x60,0xEA,0x00,0x00,0x75,0x0C,0x39,0x86,0x98,0x0E,0x00,0x00};
    if(g_m19814_inst)return;g_m19814_inst=1;
    if(!pVirtualProtect&&!init_kernel()){append_line("M19814 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M19814 exe missing");return;}
    q=exe+0x0024FB30UL;
    for(i=0;i<13;i++)if(q[i]!=sig[i]){append_line("M19814 60000-ms signature mismatch; not installed");return;}
    if(!pVirtualProtect(q,5,0x40,&oldp)){append_line("M19814 protect fail");return;}
    *(DWORD*)(q+1)=2000UL;
    pVirtualProtect(q,5,oldp,&tmp);
    append_line("M19814 experimental title refresh candidate active: 60000ms -> 2000ms at RVA 24FB31");
}

/* selector198.16: confirmed fast browser refresh fix.
   Shadowrun's browser scheduler compares elapsed time against the shared double
   60.0 at RVA 0x2F3836.  198.15 proved that redirecting this one COMISD operand
   to 2.0 seconds makes Refresh responsive.  Validate the opcode and the
   loader-relocated operand separately so this also works when Shadowrun.exe is
   rebased/ASLR-loaded at a non-preferred image base. */
static volatile DWORD g_m19816_inst=0;
static const double g_m19816_two_seconds=2.0;
static void m19816_install(void){
    BYTE *exe,*q;DWORD oldp,tmp,i,target,expected;
    static const BYTE op[4]={0x66,0x0F,0x2F,0x05};
    if(g_m19816_inst)return;g_m19816_inst=1;
    if(!pVirtualProtect&&!init_kernel()){append_line("M19816 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe");if(!exe){append_line("M19816 exe missing");return;}
    q=exe+0x002F3836UL;
    for(i=0;i<4;i++)if(q[i]!=op[i]){append_line("M19816 refresh opcode mismatch; not installed");return;}
    target=*(DWORD*)(q+4);
    expected=(DWORD)(ULONG_PTR)(exe+0x00B16168UL);
    if(target!=expected){append_line("M19816 refresh operand mismatch; not installed");return;}
    if(!pVirtualProtect(q+4,4,0x40,&oldp)){append_line("M19816 protect fail");return;}
    *(DWORD*)(q+4)=(DWORD)(ULONG_PTR)&g_m19816_two_seconds;
    pVirtualProtect(q+4,4,oldp,&tmp);
    append_line("M19816 fast browser refresh active: title 60.0s gate -> private 2.0s threshold (rebase-safe)");
}

/* selector162 stable lock semantics from selector160: clear only UI +0x144 bit0x10. */
static volatile DWORD g_m160_inst=0;
static DWORD g_m160_cont=0;
__declspec(naked) static void m160_flag10_wrap(void){__asm{
    mov byte ptr [esi+0144h],dl
    pushfd
    pushad
    mov ebx,esp
    sub esp,528
    and esp,-16
    fxsave [esp]
    cld
    push esi
    call host_browser_flags
    add esp,4
    fxrstor [esp]
    mov esp,ebx
    popad
    popfd
    jmp dword ptr [g_m160_cont]
}}
static void m160_install(void){
    BYTE *exe,*q;DWORD oldp,tmp,i;
    static const BYTE sig_or[3]={0x80,0xCA,0x40};
    static const BYTE sig_store[6]={0x88,0x96,0x44,0x01,0x00,0x00};
    if(g_m160_inst)return;g_m160_inst=1;
    if(!pVirtualProtect&&!init_kernel()){append_line("M160 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe"); if(!exe){append_line("M160 exe missing");return;}
    q=exe+0x000594DAUL; for(i=0;i<3;i++)if(q[i]!=sig_or[i]){append_line("M160 OR signature mismatch; not installed");return;}
    q=exe+0x000594DEUL; for(i=0;i<6;i++)if(q[i]!=sig_store[i]){append_line("M160 store signature mismatch; not installed");return;}
    g_m160_cont=(DWORD)(ULONG_PTR)(q+6);
    if(!pVirtualProtect(q,6,0x40,&oldp)){append_line("M160 protect fail");return;}
    q[0]=0xE9;*(DWORD*)(q+1)=(DWORD)(ULONG_PTR)m160_flag10_wrap-(DWORD)(ULONG_PTR)(q+5);q[5]=0x90;
    pVirtualProtect(q,6,oldp,&tmp);
    append_line("M160 stable browser lock fix active: clear final +0x144 bit0x10 only");
}

/* selector161 stable 5-minute delayed-crash fix. */
static volatile DWORD g_m161_inst=0;
static void m161_install(void){
    BYTE *exe,*q1,*q2;DWORD oldp,tmp,i;
    static const BYTE sig[5]={0x3D,0xE0,0x93,0x04,0x00};
    if(g_m161_inst)return;g_m161_inst=1;
    if(!pVirtualProtect&&!init_kernel()){append_line("M161 init fail");return;}
    exe=(BYTE*)find_module("Shadowrun.exe"); if(!exe){append_line("M161 exe missing");return;}
    q1=exe+0x0026048AUL; q2=exe+0x0026052CUL;
    for(i=0;i<5;i++)if(q1[i]!=sig[i]){append_line("M161 timer1 signature mismatch; not installed");return;}
    for(i=0;i<5;i++)if(q2[i]!=sig[i]){append_line("M161 timer2 signature mismatch; not installed");return;}
    if(!pVirtualProtect(q1,5,0x40,&oldp)){append_line("M161 timer1 protect fail");return;}
    *(DWORD*)(q1+1)=0xFFFFFFFFUL; pVirtualProtect(q1,5,oldp,&tmp);
    if(!pVirtualProtect(q2,5,0x40,&oldp)){append_line("M161 timer2 protect fail");return;}
    *(DWORD*)(q2+1)=0xFFFFFFFFUL; pVirtualProtect(q2,5,oldp,&tmp);
    append_line("M161 stable delayed-crash fix active: recurring 300000ms legacy refresh disabled");
}

EXPORT INT STDCALL XNetStartup(const void* p){trace_line("XNetStartup"); cleanup_player_traces();install_m101_exception(); append_line("TITLE54 experimental title alpha/state hooks HARD disabled; retail title behavior restored");
    append_line("CI24 selected dedicated-server route exempt from second-player relay steering"); append_line("CI25 dedicated relaunch identity and early endpoint adoption");
    append_line("GUIDE199.17.17 Candidate72 native PCGuideButton Show/Enabled suppression"); guide72_install(); essence_install(); fov_install(); append_line("HD58 199.25.58 HD55 quiet gameplay preserved; native D3D9 in-place COM method interception experimental"); menu_install(); menu_return_install(); host_install(); rules_install(); fire1_install(); jump1_install(); /* Do not install GUST1 passive native detours. Set the verified game image base directly so GUST3 and GUST4 corrections still install. */ g_gust1_base=ct_title_base(); gust2_install(); gust4_install(); kbm2_install(); append_line("KBM31 activation locks: native round/world gates + pawn ability lock; KBM30 timing and solo Gust preserved"); kbm5_install(); k25_menu_install(); mi_install(); cd_install(); cl_install(); mp1_install(); jip4_install(); pbw1_install(); pbw2_install(); ga1_install(); round_clock_install(ct_title_base());weapon_event_install(ct_title_base());score_install(ct_title_base()); hc1_install();lj1_install(); wsg1_install(); tj1_install(); append_line("HD13 199.25.13: Training dialog anchor correction packaged in core.data; HD4 runtime preserved"); append_line("HD4 199.25.4: HD Video Display Mode CRLF value-list compatibility"); append_line("HD3 199.25.3: resolve forwarder exports safely in HD resource verification"); append_line("HD2 199.25.2: known HD UI TOC compatibility for browser listings"); append_line("HD1 199.25.1 enabled: HD UI 1.1.0 compatibility; RE functionality preserved"); append_line("SR selector199.15 dedicated rejoin remote-member gate + same-WAN host route"); append_line("ONLINE199.15 prevents duplicate XSessionJoinRemote announcements from re-triggering second-player relay steering; 199.14 route/199.12 identity+population preserved"); append_line("HOST17-QUIET2 199.22.27 active: HOST17 password/heartbeat behavior preserved; high-frequency packet disk tracing disabled"); append_line("HOST18 mesh-lease fix active: dedicated host SID refreshed every 10s without broad session mutation"); append_line("HOST19 199.22.38 clean candidate: HOST18 mesh lease + fresh direct-first state on session teardown; SYNC diagnostics disabled"); append_line("HOST20 199.23.1 lobby restore candidate: corrected HOST4 lobby asset + fail-closed runtime vtable discovery; no networking changes"); srd_load_config(); br1_install(); m1984_install(); install_m140_once(); install_m143_once(); m160_install(); m19816_install(); m161_install(); install_m46_once(); install_m48_once(); install_m83_once(); install_m84_once(); install_m85_once(); install_m86_once(); install_m55_once(); install_m68_once(); install_m97_once(); install_m108_callsite(); (void)p; dbg("ShadowrunNativeXLive: XNetStartup selector177\n"); return 0; }
EXPORT INT STDCALL XNetCleanup(void){trace_line("XNetCleanup"); return 0; }
EXPORT INT STDCALL XNetCreateKey(XNKID *id,XNKEY *key){
    trace_line("XNetCreateKey");
    if(!id||!key)return ERROR_INVALID_PARAMETER;
    for(int i=0;i<8;i++)id->ab[i]=rnd8();
    for(int i=0;i<16;i++)key->ab[i]=rnd8();
    sr176_note_host_sid(id);
    return 0;
}
EXPORT INT STDCALL XNetRegisterKey(const XNKID* id,const XNKEY* key){trace_line("XNetRegisterKey"); (void)key; sr176_note_session(id); return 0; }
EXPORT INT STDCALL XNetUnregisterKey(const XNKID* id){trace_line("XNetUnregisterKey"); (void)id; return 0; }
static DWORD g_dedicated_advert_active;
#include "client_identity25.inc"
EXPORT INT STDCALL XNetXnAddrToInAddr(const XNADDR* a,const XNKID* id,IN_ADDR* out){
    int dedi_state;
    if(!a||!out)return ERROR_INVALID_PARAMETER;

    /* selector199.6/199.5: the stock browser row carries our high-bit dedicated marker.
       Arm the two historically-proven exact RTTI mismatch guards only when the
       title resolves a KID belonging to such a row.  Private/system-link joins
       therefore retain selector198.16/197 behavior unchanged. */
    dedi_state=srd_match_dedicated_state(id);
    if(dedi_state==1 && !g_remote_dedicated_active){
        g_remote_dedicated_active=1;
        g_dj15_direct=g_dj15_relay=g_dj15_rx_direct=g_dj15_rx_relay=0;
        g_remote_dedicated_kid_valid=id?1UL:0UL;
        if(id)memcpy(&g_remote_dedicated_kid,id,sizeof(g_remote_dedicated_kid));
#ifdef SR_SELECTOR184
        m184_dedi_remote_reset();
#endif
        install_m121();install_m124();
        append_line("O210 DEDICLIENT active: exact M122/M125 guards armed");
        append_line("O217 DEDICLIENT remote-member tracking reset");
    }else if(dedi_state==1 && g_remote_dedicated_active && id){
        g_remote_dedicated_kid_valid=1;
        memcpy(&g_remote_dedicated_kid,id,sizeof(g_remote_dedicated_kid));
    }else if(dedi_state==0 && g_remote_dedicated_active){
        g_remote_dedicated_active=0;
        g_remote_dedicated_kid_valid=0;
        mem_zero(&g_remote_dedicated_kid,sizeof(g_remote_dedicated_kid));
#ifdef SR_SELECTOR184
        m184_dedi_remote_reset();
#endif
        append_line("O210 DEDICLIENT cleared: selected row is not dedicated");
    }

    c25_adopt(a,id);
    /* selector166: if the recv edge already exposed a 127.77/127.78 virtual
       address, preserve it rather than hashing the synthetic address again.
       If the newly learned LAN client still presents 127.0.0.1:<port> inside
       its XNADDR, consume the one-shot inbound hint so it resolves to the same
       127.78 token learned from the real source endpoint. */
    if(c25_local(a,id)){
        out->s_addr=virtual_ip_for_port_net(a->wPortOnline);
        /* LJ2a: preserve the session/relay lease side effects of note_xna,
           without letting a remote cached address replace the local address.
           Private admission needs this HELLO before any remote peer exists. */
        if(id){
            sr176_session_note(id->ab);
            if(g_game_socket!=INVALID_SOCKET)sr176_ensure_hello(g_game_socket,id->ab,0);
        }
        /* Self is never a remote map owner; retain the remote inbound hint. */
        return 0;
    } else if(is_virtual_peer_ip(a->inaOnline.s_addr)){
        out->s_addr=a->inaOnline.s_addr;
        if(g_inbound_hint_armed && out->s_addr==g_inbound_hint_virt_ip){
            g_inbound_hint_armed=0;
            append_line("O166 XNADDR_HINT satisfied-by-virtual-input");
        }
    } else if(g_auto_relay_fallback &&
              g_auto_relay_candidate &&
              auto_relay_kid_equal(id) &&
              g_auto_relay_virt_ip &&
              g_srd_cfg.enabled &&
              g_srd_cfg.ip &&
              g_srd_cfg.port_net &&
              a->inaOnline.s_addr==g_auto_relay_direct_ip &&
              a->wPortOnline==g_auto_relay_direct_port){
        /* selector175: after selector174 switches the selected peer to relay,
           Shadowrun resolves the original directory XNADDR again.  Do not
           derive a new 127.78 token from that direct endpoint: that split the
           handshake across two synthetic peers (old relay peer vs new direct
           peer) and prevented XSessionJoinRemote.  Reuse the exact original
           virtual identity and keep its physical target on the relay. */
        out->s_addr=g_auto_relay_virt_ip;
        peer_map_set(out->s_addr,g_auto_relay_logical_port,g_srd_cfg.ip,g_srd_cfg.port_net);
        g_relay_peer_active=1;g_relay_peer_virt_ip=out->s_addr;
        g_relay_peer_real_ip=g_srd_cfg.ip;g_relay_peer_real_port=g_srd_cfg.port_net;
        g_relay_peer_logical_port=g_auto_relay_logical_port;copy_kid8(g_relay_peer_kid,g_auto_relay_kid);
        if(!g_dj15_reuse_logged){g_dj15_reuse_logged=1;char z[16];append_text("O175 FALLBACK_REUSE direct_ip=");u32hex(z,g_auto_relay_direct_ip);append_text(z);append_text(" direct_portnet=");u32hex(z,(DWORD)g_auto_relay_direct_port);append_text(z);append_text(" relay_ip=");u32hex(z,g_srd_cfg.ip);append_text(z);append_text(" relay_portnet=");u32hex(z,(DWORD)g_srd_cfg.port_net);append_text(z);append_text(" -> virt_ip=");u32hex(z,out->s_addr);append_line(z);}
    } else if(a->inaOnline.s_addr==physical_loopback_ip() &&
              relay_kid_equal(id) &&
              g_relay_peer_virt_ip &&
              g_relay_peer_real_ip &&
              g_relay_peer_real_port &&
              a->wPortOnline==g_relay_peer_logical_port){
        out->s_addr=g_relay_peer_virt_ip;
        peer_map_set(out->s_addr,g_relay_peer_logical_port,g_relay_peer_real_ip,g_relay_peer_real_port);
        {char z[16];append_text("O173 RELAY_REUSE loopback_portnet=");u32hex(z,(DWORD)a->wPortOnline);append_text(z);append_text(" real_ip=");u32hex(z,g_relay_peer_real_ip);append_text(z);append_text(" real_portnet=");u32hex(z,(DWORD)g_relay_peer_real_port);append_text(z);append_text(" -> virt_ip=");u32hex(z,out->s_addr);append_line(z);}
    } else if(g_punch_host_active && punch_kid_equal(id) && g_punch_host_real_ip && g_punch_host_real_port){
        out->s_addr=remote_virtual_ip_for_endpoint(g_punch_host_real_ip,g_punch_host_real_port,id);
        peer_map_set(out->s_addr,a->wPortOnline,g_punch_host_real_ip,g_punch_host_real_port);
        {char z[16];append_text("O170 PUNCH_XNADDR host_ip=");u32hex(z,g_punch_host_real_ip);append_text(z);append_text(" real_portnet=");u32hex(z,(DWORD)g_punch_host_real_port);append_text(z);append_text(" advertised_portnet=");u32hex(z,(DWORD)a->wPortOnline);append_text(z);append_text(" -> virt_ip=");u32hex(z,out->s_addr);append_line(z);}
    } else if(a->inaOnline.s_addr==physical_loopback_ip() &&
              g_sl_join_active &&
              g_sl_join_selected &&
              sl_kid_equal(id) &&
              g_sl_join_real_ip &&
              a->wPortOnline==g_sl_join_game_port){
        out->s_addr=remote_virtual_ip_for_endpoint(g_sl_join_real_ip,a->wPortOnline,id);
        peer_map_set(out->s_addr,a->wPortOnline,g_sl_join_real_ip,a->wPortOnline);
        {char z[16];append_text("O168 SL_JOIN_REUSE real_ip=");u32hex(z,g_sl_join_real_ip);append_text(z);append_text(" game_portnet=");u32hex(z,(DWORD)a->wPortOnline);append_text(z);append_text(" -> virt_ip=");u32hex(z,out->s_addr);append_line(z);}
    } else if(a->inaOnline.s_addr==physical_loopback_ip() &&
              g_sl_join_active &&
              g_sl_advert_armed &&
              g_sl_advert_real_ip &&
              a->wPortOnline!=(WORD)0xF203){
        DWORD real_ip=g_sl_advert_real_ip;
        out->s_addr=remote_virtual_ip_for_endpoint(real_ip,a->wPortOnline,id);
        peer_map_set(out->s_addr,a->wPortOnline,real_ip,a->wPortOnline);
        sl_join_select(real_ip,a->wPortOnline,id);
        g_sl_advert_armed=0;
        {char z[16];append_text("O168 SL_JOIN_BIND real_ip=");u32hex(z,real_ip);append_text(z);append_text(" game_portnet=");u32hex(z,(DWORD)a->wPortOnline);append_text(z);append_text(" -> virt_ip=");u32hex(z,out->s_addr);append_line(z);}
    } else if(a->inaOnline.s_addr==physical_loopback_ip() &&
              g_inbound_hint_armed &&
              a->wPortOnline==g_inbound_hint_port){
        out->s_addr=g_inbound_hint_virt_ip;
        g_inbound_hint_armed=0;
        {char z[16];append_text("O166 XNADDR_HINT loopback_port=");u32hex(z,(DWORD)a->wPortOnline);append_text(z);append_text(" -> virt_ip=");u32hex(z,out->s_addr);append_line(z);}
    } else if(a->inaOnline.s_addr==physical_loopback_ip() &&
              g_inbound_hint_armed &&
              g_online_host_active &&
              g_inbound_hint_port!=(WORD)0xF203 &&
              a->wPortOnline!=(WORD)0xF203){
        /* Across NAT the client still advertises its local game port (normally
           1000), but recvfrom() sees the translated public source port (for
           example 45537).  Keep the observed real endpoint for outbound UDP,
           while rebinding the virtual port to the advertised XNADDR port so
           Shadowrun sees one stable synthetic peer on both send and receive. */
        SR_PEER_MAP *m=peer_map_by_virtual(g_inbound_hint_virt_ip);
        out->s_addr=g_inbound_hint_virt_ip;
        if(m){
            DWORD real_ip=m->route_ip; WORD real_port=m->route_port;
            peer_map_set(out->s_addr,a->wPortOnline,real_ip,real_port);
            {char z[16];append_text("O169 NAT_XNADDR real_ip=");u32hex(z,real_ip);append_text(z);append_text(" observed_portnet=");u32hex(z,(DWORD)real_port);append_text(z);append_text(" advertised_portnet=");u32hex(z,(DWORD)a->wPortOnline);append_text(z);append_text(" -> virt_ip=");u32hex(z,out->s_addr);append_line(z);}
        }else{
            append_line("O169 NAT_XNADDR missing-peer-map");
        }
        g_inbound_hint_armed=0;
    } else if(a->inaOnline.s_addr && a->inaOnline.s_addr!=physical_loopback_ip() && a->inaOnline.s_addr!=0xFFFFFFFFUL){
        out->s_addr=remote_virtual_ip_for_endpoint(a->inaOnline.s_addr,a->wPortOnline,id);
        if(g_auto_relay_available && srd_match_kid(id) &&
           !(a->inaOnline.s_addr==g_srd_cfg.ip && a->wPortOnline==g_srd_cfg.port_net)){
            int same=(g_auto_relay_candidate && auto_relay_kid_equal(id) && g_auto_relay_virt_ip==out->s_addr);
            g_auto_relay_candidate=1;g_auto_relay_fallback=0;g_auto_relay_virt_ip=out->s_addr;
            g_auto_relay_direct_ip=a->inaOnline.s_addr;g_auto_relay_direct_port=a->wPortOnline;
            g_auto_relay_logical_port=a->wPortOnline;copy_kid8(g_auto_relay_kid,id?id->ab:0);
            if(!same){char z[16];g_auto_relay_send_count=0;g_auto_relay_inbound_seen=0;g_auto_relay_seen_logged=0;append_text("O174 DIRECT_CANDIDATE real_ip=");u32hex(z,g_auto_relay_direct_ip);append_text(z);append_text(" portnet=");u32hex(z,(DWORD)g_auto_relay_direct_port);append_text(z);append_text(" virt_ip=");u32hex(z,g_auto_relay_virt_ip);append_line(z);}
        }
        if(g_srd_cfg.enabled &&
           a->inaOnline.s_addr==g_srd_cfg.ip &&
           a->wPortOnline==g_srd_cfg.port_net &&
           g_game_port_net){
            g_relay_peer_active=1;
            g_relay_peer_virt_ip=out->s_addr;
            g_relay_peer_real_ip=a->inaOnline.s_addr;
            g_relay_peer_real_port=a->wPortOnline;
            g_relay_peer_logical_port=g_game_port_net;
            copy_kid8(g_relay_peer_kid,id?id->ab:0);
            peer_map_set(out->s_addr,g_relay_peer_logical_port,g_relay_peer_real_ip,g_relay_peer_real_port);
            {char z[16];append_text("O173 RELAY_BIND real_ip=");u32hex(z,g_relay_peer_real_ip);append_text(z);append_text(" real_portnet=");u32hex(z,(DWORD)g_relay_peer_real_port);append_text(z);append_text(" logical_portnet=");u32hex(z,(DWORD)g_relay_peer_logical_port);append_text(z);append_text(" virt_ip=");u32hex(z,out->s_addr);append_line(z);}
        }else{
            if(g_auto_relay_fallback && out->s_addr==g_auto_relay_virt_ip){
                peer_map_set(out->s_addr,g_auto_relay_logical_port,g_srd_cfg.ip,g_srd_cfg.port_net);
            }else{
                peer_map_set(out->s_addr,a->wPortOnline,a->inaOnline.s_addr,a->wPortOnline);
            }
            {char z[16];append_text("O165 REMOTE_VIP real_ip=");u32hex(z,a->inaOnline.s_addr);append_text(z);append_text(" portnet=");u32hex(z,(DWORD)a->wPortOnline);append_text(z);append_text(" virt_ip=");u32hex(z,out->s_addr);append_line(z);}
        }
    } else {
        out->s_addr=virtual_ip_for_port_net(a->wPortOnline);
    }

    sr176_note_xna(a,id,out);
    peer_map_tag_kid(out->s_addr,id);
    if(id && a->inaOnline.s_addr && a->inaOnline.s_addr!=physical_loopback_ip() && peer_map_real_count(a->inaOnline.s_addr,a->wPortOnline)>1){
        char z[16];append_text("O190 KEY_SPLIT real_ip=");u32hex(z,a->inaOnline.s_addr);append_text(z);append_text(" portnet=");u32hex(z,(DWORD)a->wPortOnline);append_text(z);append_text(" virt=");u32hex(z,out->s_addr);append_line(z);
    }

    if(g_translate_log_count<64){
        char h0[16],h1[16],hp[16],hi[16];
        DWORD k0=0,k1=0;
        if(id){
            k0=((DWORD)id->ab[0])|((DWORD)id->ab[1]<<8)|((DWORD)id->ab[2]<<16)|((DWORD)id->ab[3]<<24);
            k1=((DWORD)id->ab[4])|((DWORD)id->ab[5]<<8)|((DWORD)id->ab[6]<<16)|((DWORD)id->ab[7]<<24);
        }
        u32hex(h0,k0); u32hex(h1,k1); u32hex(hp,(DWORD)a->wPortOnline); u32hex(hi,out->s_addr);
        append_text("M94 XNADDR2IN pid=");
        { char hx[16]; u32hex(hx,pGetCurrentProcessId?pGetCurrentProcessId():0); append_text(hx); }
        append_text(" in_ip="); {char hx[16];u32hex(hx,a->inaOnline.s_addr);append_text(hx);}
        append_text(" portnet="); append_text(hp);
        append_text(" kid0="); append_text(h0);
        append_text(" kid1="); append_text(h1);
        append_text(" out="); append_line(hi);
        g_translate_log_count++;
    }
    return 0;
}
EXPORT INT STDCALL XNetServerToInAddr(IN_ADDR a,DWORD service,IN_ADDR* out){trace_line("XNetServerToInAddr"); (void)service; if(!out)return ERROR_INVALID_PARAMETER; *out=a; return 0; }
EXPORT INT STDCALL XNetInAddrToString(IN_ADDR a,char* buf,INT n){trace_line("XNetInAddrToString");
    /* lightweight dotted decimal, enough for debug/UI */
    if(!buf||n<8)return ERROR_INVALID_PARAMETER; BYTE *b=(BYTE*)&a.s_addr; int pos=0;
    for(int k=0;k<4;k++){ unsigned v=b[k]; char tmp[3]; int t=0; do{tmp[t++]=(char)('0'+v%10);v/=10;}while(v&&t<3); while(t&&pos<n-1)buf[pos++]=tmp[--t]; if(k<3&&pos<n-1)buf[pos++]='.'; }
    buf[pos]=0; return 0;
}
EXPORT INT STDCALL XNetUnregisterInAddr(IN_ADDR a){trace_line("XNetUnregisterInAddr"); (void)a; return 0; }
EXPORT INT STDCALL XNetConnect(IN_ADDR a){trace_line("XNetConnect"); (void)a; return 0; }
EXPORT DWORD STDCALL XNetGetConnectStatus(IN_ADDR a){trace_line("XNetGetConnectStatus"); (void)a; return XNET_CONNECT_STATUS_CONNECTED; }
EXPORT DWORD STDCALL XNetGetTitleXnAddr(XNADDR* a){
    DWORD tag;
    WORD portNet;
    if(!a)return 1;
    mem_zero(a,sizeof(*a));

    tag=local_instance_tag();
    portNet=g_local_bound_port_net?g_local_bound_port_net:XSocketHTONS(3074);

    a->ina.s_addr=0x0100007FUL;
    a->inaOnline.s_addr=0x0100007FUL;
    a->wPortOnline=portNet;
    a->abEnet[0]=0x02;
    a->abEnet[1]=(BYTE)tag;
    a->abEnet[2]=(BYTE)(tag>>8);
    a->abEnet[3]=(BYTE)(tag>>16);
    a->abEnet[4]=(BYTE)(tag>>24);
    a->abEnet[5]=0x01;
    for(int i=0;i<20;i++)a->abOnline[i]=(BYTE)(0x80+i+(tag&0x1F));

    if(g_xnaddr_log_count<12){
        SOCKADDR_IN sa;
        mem_zero(&sa,sizeof(sa));
        sa.sin_family=AF_INET;
        sa.sin_port=a->wPortOnline;
        sa.sin_addr=a->ina;
        log_sockaddr("XNetGetTitleXnAddr",&sa,sizeof(sa));
        g_xnaddr_log_count++;
    }
    return XNET_GET_XNADDR_STATIC|XNET_GET_XNADDR_GATEWAY|XNET_GET_XNADDR_DNS|XNET_GET_XNADDR_ONLINE;
}
EXPORT DWORD STDCALL XNetSetSystemLinkPort(DWORD p){log_name_u32("XNetSetSystemLinkPort",p); return 0; }
static XNQOS_LITE g_qos_lookup;
static XNQOS_LITE g_qos_service;
static DWORD qos_match_ping_for_xna(const XNADDR *x){
    DWORD n=g_srd_match_count,i;if(!n)return 1;
    if(x){for(i=0;i<n;i++){const XNADDR *mx=(const XNADDR*)(g_srd_matches[i].info+8);if((x->inaOnline.s_addr&&x->inaOnline.s_addr==mx->inaOnline.s_addr)||(x->wPortOnline&&x->wPortOnline==mx->wPortOnline))return g_srd_matches[i].ping_ms?g_srd_matches[i].ping_ms:1;}}
    return g_srd_matches[0].ping_ms?g_srd_matches[0].ping_ms:1;
}
static void qos_fill_info(XNQOSINFO_LITE *q,DWORD ping,DWORD probes){
    mem_zero(q,sizeof(*q));q->bFlags=XNET_XNQOSINFO_COMPLETE|XNET_XNQOSINFO_TARGET_CONTACTED;
    q->cProbesXmit=(WORD)(probes?probes:1);q->cProbesRecv=q->cProbesXmit;q->wRttMinInMsecs=(WORD)(ping>0xFFFF?0xFFFF:ping);q->wRttMedInMsecs=q->wRttMinInMsecs;
    q->dwUpBitsPerSec=100000000UL;q->dwDnBitsPerSec=100000000UL;
}
EXPORT INT STDCALL XNetQosListen(const XNKID* a,const BYTE* b,DWORD c,DWORD d,DWORD e){
    char z[16];void *retaddr=__builtin_return_address(0);trace_line("XNetQosListen");append_text("O199 QOSLISTEN kid=");u32hex(z,(DWORD)(ULONG_PTR)a);append_text(z);append_text(" data=");u32hex(z,(DWORD)(ULONG_PTR)b);append_text(z);append_text(" cb=");u32hex(z,c);append_text(z);append_text(" bps=");u32hex(z,d);append_text(z);append_text(" flags=");u32hex(z,e);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)retaddr);append_line(z);
    /* selector198.11: keep only the proven live metadata decoder. The 198.5-
       198.9 payload/memory/code dumps were development diagnostics and are
       intentionally removed from the stable build. */
    srd_live_metadata_update_from_qos(b,c,e);
    return 0;
}
EXPORT INT STDCALL XNetQosLookup(DWORD cxna,const XNADDR*const* apxna,const XNKID*const* apxnkid,const XNKEY*const* apxnkey,DWORD cina,const IN_ADDR* aina,const DWORD* serviceIds,DWORD probes,DWORD bits,DWORD flags,HANDLE event,void**outQos){
    DWORD n=cxna+cina,i;char z[16];trace_line("XNetQosLookup");
    append_text("O199 QOSLOOKUP cxna=");u32hex(z,cxna);append_text(z);append_text(" cina=");u32hex(z,cina);append_text(z);append_text(" probes=");u32hex(z,probes);append_text(z);append_text(" bits=");u32hex(z,bits);append_text(z);append_text(" flags=");u32hex(z,flags);append_text(z);append_text(" event=");u32hex(z,(DWORD)(ULONG_PTR)event);append_text(z);append_text(" out=");u32hex(z,(DWORD)(ULONG_PTR)outQos);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);
    (void)apxnkid;(void)apxnkey;(void)aina;(void)serviceIds;if(n>8)n=8;mem_zero(&g_qos_lookup,sizeof(g_qos_lookup));g_qos_lookup.cxnqos=n;g_qos_lookup.cxnqosPending=0;
    for(i=0;i<n;i++){const XNADDR*x=(i<cxna&&apxna)?apxna[i]:0;DWORD ping=qos_match_ping_for_xna(x);qos_fill_info(&g_qos_lookup.axnqosinfo[i],ping,probes);append_text("O199 QOSRESULT idx=");u32hex(z,i);append_text(z);append_text(" ping=");u32hex(z,ping);append_text(z);if(x){append_text(" ina=");u32hex(z,x->ina.s_addr);append_text(z);append_text(" online=");u32hex(z,x->inaOnline.s_addr);append_text(z);append_text(" port=");u32hex(z,(DWORD)x->wPortOnline);append_text(z);}append_text("\r\n");}
    if(outQos)*outQos=&g_qos_lookup;if(event&&pSetEvent)pSetEvent(event);return 0;
}
EXPORT INT STDCALL XNetQosServiceLookup(DWORD flags,HANDLE event,void** outQos){
    char z[16];trace_line("XNetQosServiceLookup");mem_zero(&g_qos_service,sizeof(g_qos_service));g_qos_service.cxnqos=1;g_qos_service.cxnqosPending=0;qos_fill_info(&g_qos_service.axnqosinfo[0],1,1);
    append_text("O199 QOSSERVICE flags=");u32hex(z,flags);append_text(z);append_text(" event=");u32hex(z,(DWORD)(ULONG_PTR)event);append_text(z);append_text(" out=");u32hex(z,(DWORD)(ULONG_PTR)outQos);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);
    if(outQos)*outQos=&g_qos_service;if(event&&pSetEvent)pSetEvent(event);trace_line("XNetQosServiceLookup_OK");return 0;
}
EXPORT INT STDCALL XNetQosRelease(void* p){char z[16];trace_line("XNetQosRelease");append_text("O199 QOSRELEASE ptr=");u32hex(z,(DWORD)(ULONG_PTR)p);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);return 0;}

/* ----- GFWL protected-buffer compatibility -----
   0.1e deliberately uses DLL-owned static storage. Shadowrun only requests a
   small boot-time protected buffer here, and avoiding HeapAlloc lets us isolate
   ABI/semantic issues from kernel API resolution. */

typedef struct { DWORD magic; DWORD size; DWORD in_use; BYTE data[4096]; } PBUF_SLOT;
#define PBUF_MAGIC 0x50425546UL
#define PBUF_SLOT_COUNT 16
static PBUF_SLOT g_pbuf_slots[PBUF_SLOT_COUNT];

static PBUF_SLOT* pbuf_find(void *p){
    DWORD i;
    for(i=0;i<PBUF_SLOT_COUNT;i++)
        if(g_pbuf_slots[i].in_use && p==(void*)g_pbuf_slots[i].data)
            return &g_pbuf_slots[i];
    return 0;
}

EXPORT INT STDCALL XLivePBufferAllocate(INT size, void **out){
    DWORD i;
    trace_line("XLivePBufferAllocate");
    if(!out || size<=0 || size>4096) return ERROR_INVALID_PARAMETER;
    for(i=0;i<PBUF_SLOT_COUNT;i++){
        PBUF_SLOT *s=&g_pbuf_slots[i];
        if(!s->in_use){
            s->magic=PBUF_MAGIC; s->size=(DWORD)size; s->in_use=1;
            mem_zero(s->data,sizeof(s->data));
            *out=s->data;
            trace_line("XLivePBufferAllocate_OK");
            return ERROR_SUCCESS;
        }
    }
    *out=0;
    trace_line("XLivePBufferAllocate_NO_SLOTS");
    return 8;
}
EXPORT INT STDCALL XLivePBufferFree(void *p){
    PBUF_SLOT *s;
    trace_line("XLivePBufferFree");
    if(!p) return ERROR_SUCCESS;
    s=pbuf_find(p);
    if(!s) return ERROR_INVALID_PARAMETER;
    s->magic=0; s->size=0; s->in_use=0;
    mem_zero(s->data,sizeof(s->data));
    return ERROR_SUCCESS;
}
/* HUD reads the existing protected balance without per-frame API tracing. */
static int cash1_protected(DWORD buffer,DWORD offset,DWORD *value){
 PBUF_SLOT *s=pbuf_find((void*)(ULONG_PTR)buffer);
 if(!s||offset>s->size||s->size-offset<4)return 0;
 *value=*(DWORD*)(s->data+offset);return 1;
}
EXPORT INT STDCALL XLivePBufferGetDWORD(void *p,DWORD offset,DWORD *out){
    PBUF_SLOT *s=pbuf_find(p);
    trace_line("XLivePBufferGetDWORD");
    if(!s || !out || offset>s->size || s->size-offset<4) return ERROR_INVALID_PARAMETER;
    *out=*(DWORD*)(s->data+offset);
    return ERROR_SUCCESS;
}
EXPORT INT STDCALL XLivePBufferSetDWORD(void *p,DWORD offset,DWORD value){
    PBUF_SLOT *s=pbuf_find(p);
    trace_line("XLivePBufferSetDWORD");
    if(!s || offset>s->size || s->size-offset<4) return ERROR_INVALID_PARAMETER;
    *(DWORD*)(s->data+offset)=value;
    return ERROR_SUCCESS;
}

/* ----- local identity / boot ----- */
EXPORT DWORD STDCALL XLiveInitialize(void* p){trace_line("XLiveInitialize");cs_install();(void)p;dbg("ShadowrunNativeXLive: XLiveInitialize\n");return 0;}
/* Selector126: genuine GFWL XSessionStart returns ERROR_IO_PENDING while the
   XOVERLAPPED is still pending, then completes it asynchronously shortly
   afterward.  Keep this narrow: only XSessionStart uses this deferred state. */
static volatile DWORD *g_session_start_pending_ov;
static DWORD g_session_start_async_seq;
static void arm_session_start_async(void *overlapped){
    DWORD *p=(DWORD*)overlapped;
    if(!p)return;
    p[0]=997;              /* ERROR_IO_PENDING, observed from real xlive.dll */
    p[1]=0;
    p[6]=ERROR_SUCCESS;    /* extended error remains success */
    g_session_start_pending_ov=p;
    g_session_start_async_seq++;
    append_line("XSessionStart_PENDING_ASYNC");
}
static void pump_session_start_async(void *specific){
    DWORD *p=(DWORD*)g_session_start_pending_ov;
    if(!p)return;
    if(specific && p!=(DWORD*)specific)return;
    /* Reference v2.10 transition: d0 0x3E5->0 and d2->0; d3/d7 remain. */
    p[0]=ERROR_SUCCESS;
    p[1]=0;
    p[2]=0;
    p[6]=ERROR_SUCCESS;
    g_session_start_pending_ov=0;
    append_line("XSessionStart_ASYNC_COMPLETE");
}
EXPORT DWORD STDCALL XLiveInput(void* p){trace_line("XLiveInput");mh12_heartbeat(0);rules_poll();srd_directory_heartbeat_tick();(void)p;pump_session_start_async(0);return 0;}
EXPORT DWORD STDCALL XLiveRender(void){trace_line("XLiveRender");h56_flush();kbm2_flush();kbm5_flush();mh12_heartbeat(1);srd_directory_heartbeat_tick();pump_session_start_async(0);return 0;}
EXPORT DWORD STDCALL XLiveUninitialize(void){trace_line("XLiveUninitialize");return 0;}
EXPORT DWORD STDCALL XLiveOnCreateDevice(void* device, void* presentParams){trace_line("XLiveOnCreateDevice");(void)device;(void)presentParams;trace_line("XLiveOnCreateDevice_OK");return 0;}
EXPORT DWORD STDCALL XLiveOnDestroyDevice(void){trace_line("XLiveOnDestroyDevice");return 0;}
EXPORT DWORD STDCALL XLiveOnResetDevice(void* p){trace_line("XLiveOnResetDevice");(void)p;return 0;}
/* Clipboard shortcuts are scoped by the native edit event to the active
 * private Host Options field. Reject the entire paste if it is too long or
 * unterminated, and never write unvalidated clipboard contents to the edit. */
static int rules_clip_read(WORD *dst){
    typedef DWORD (STDCALL *ClipFn)(DWORD);
    typedef DWORD (STDCALL *CloseFn)(void);
    void *user=find_module("user32.dll"),*kernel=find_module("kernel32.dll");
    if(!user||!kernel||!pGetProcAddress)return 0;
    ClipFn open=(ClipFn)pGetProcAddress(user,"OpenClipboard"),get=(ClipFn)pGetProcAddress(user,"GetClipboardData"),
        size=(ClipFn)pGetProcAddress(kernel,"GlobalSize"),lock=(ClipFn)pGetProcAddress(kernel,"GlobalLock"),
        unlock=(ClipFn)pGetProcAddress(kernel,"GlobalUnlock");
    CloseFn close=(CloseFn)pGetProcAddress(user,"CloseClipboard");
    if(!open||!get||!size||!lock||!unlock||!close||!open(0))return 0;
    DWORD block=get(13),units=block?size(block)/sizeof(WORD):0,i=0;
    const WORD *src=units?(const WORD*)(ULONG_PTR)lock(block):0;int ok=0;
    if(src){
        while(i<units&&i<8&&src[i]){dst[i]=src[i];++i;}
        ok=i<units&&i<8&&src[i]==0;dst[i]=0;unlock(block);
    }
    close();return ok;
}
static int rules_clip_write(const WORD *src){
    WORD data[17]={0};DWORD n=rules_length(src);
    for(DWORD i=0;i<n;i++)data[i]=src[i];
    return pm_clipboard(data);
}
EXPORT DWORD STDCALL XLivePreTranslateMessage(void* p){
    typedef struct { DWORD hwnd,message,wParam,lParam,time; LONG x,y; } HOST37_MSG;
    HOST37_MSG *m=(HOST37_MSG*)p;
    pump_session_start_async(0);
    if(m&&cl_message(m))return 1;
    if(m&&m->message==0x302&&rules_active()){
        DWORD input=host_read(g_fov_base,0xe79680);
        if(input&&m->hwnd==host_read(input,0x50)){
            DWORD focus=((RULE_ONE)(ULONG_PTR)(g_fov_base+0x7809a0))(255);
            int index=rules_index(focus);
            if(index>=0)return rules_key(index,'V',4);
        }
    }
    if(m&&host37_password_key(m->message,m->wParam))return 1;
    return 0;
}
EXPORT DWORD STDCALL XOnlineStartup(void){
    char b[16]; trace_line("XOnlineStartup"); append_text("O134 XOnlineStartup caller="); u32hex(b,(DWORD)(ULONG_PTR)__builtin_return_address(0)); append_line(b); srd_heartbeat_worker_start(); return 0;
}
EXPORT DWORD STDCALL XOnlineCleanup(void){
    char b[16]; trace_line("XOnlineCleanup"); append_text("O134 XOnlineCleanup caller="); u32hex(b,(DWORD)(ULONG_PTR)__builtin_return_address(0)); append_line(b); return 0;
}
EXPORT DWORD STDCALL XLiveSignin(DWORD a,DWORD b,const void*c,DWORD d){trace_line("XLiveSignin");(void)a;(void)b;(void)c;(void)d;return 0;}
EXPORT DWORD STDCALL XLiveManageCredentials(DWORD a,const void*b,void*c){trace_line("XLiveManageCredentials");(void)a;(void)b;(void)c;return 0;}
EXPORT DWORD STDCALL XUserGetSigninState(DWORD idx){trace_line("XUserGetSigninState");return idx==0?SIGNED_IN_TO_LIVE:0;}
EXPORT DWORD STDCALL XUserGetXUID(DWORD idx,XUID*out){
    DWORD tag; char z[32]; static DWORD logged;
    if(!out)return ERROR_INVALID_PARAMETER;
    if(idx){*out=0;return 0x8015000FUL;}
    tag=local_instance_tag();
    *out=0x5348525500000000ULL | (XUID)tag;
    if(!logged){
        logged=1;
        append_text("O181 LOCAL_XUID lo=");u32hex(z,(DWORD)(*out));append_text(z);append_text(" hi=");u32hex(z,(DWORD)((*out)>>32));append_line(z);
    }
    return 0;
}
EXPORT DWORD STDCALL XUserGetName(DWORD idx,CHAR*out,DWORD len){
    const char *n="Shadowrun";
    DWORD i=0,tag;
    static const char h[]="0123456789ABCDEF";
    if(!out||!len)return ERROR_INVALID_PARAMETER;
    if(idx){out[0]=0;return 0x8015000FUL;}
    while(i+1<len&&n[i]){out[i]=n[i];i++;}
    tag=local_instance_tag();
    if(i+5<len){
        out[i++]=h[(tag>>12)&15];
        out[i++]=h[(tag>>8)&15];
        out[i++]=h[(tag>>4)&15];
        out[i++]=h[tag&15];
    }
    out[i]=0;
    return 0;
}
EXPORT DWORD STDCALL XUserCheckPrivilege(DWORD idx,DWORD priv,BOOL*ok){trace_line("XUserCheckPrivilege");(void)priv;if(ok)*ok=(idx==0);return idx?0x8015000FUL:0;}
EXPORT HANDLE STDCALL XNotifyCreateListener(ULONGLONG a){trace_line("XNotifyCreateListener");(void)a;return (HANDLE)1;}
EXPORT BOOL STDCALL XNotifyGetNext(HANDLE h,DWORD filter,DWORD*id,ULONG_PTR*param){trace_line("XNotifyGetNext");pump_session_start_async(0);(void)h;(void)filter;if(id)*id=0;if(param)*param=0;return 0;}
EXPORT void STDCALL XNotifyPositionUI(DWORD p){trace_line("XNotifyPositionUI");(void)p;}
EXPORT DWORD STDCALL XGetOverlappedExtendedError(void*p){
    trace_line("XGetOverlappedExtendedError");
    if(!p) return ERROR_INVALID_PARAMETER;
    return ((DWORD*)p)[6];
}
EXPORT DWORD STDCALL XGetOverlappedResult(void*p,DWORD*r,BOOL wait){
    trace_line("XGetOverlappedResult");
    (void)wait;
    if(p && (DWORD*)p==(DWORD*)g_session_start_pending_ov) pump_session_start_async(p);
    if(r)*r=p?((DWORD*)p)[1]:0;
    return p?((DWORD*)p)[0]:0;
}
EXPORT DWORD STDCALL XHVCreateEngine(void*a,void*b,void**out){trace_line("XHVCreateEngine");(void)a;(void)b;if(out)*out=0;return 0;}

/* Known early/session calls with explicit stack-safe signatures. These are placeholders. */
EXPORT DWORD STDCALL XUserSetContext(DWORD a,DWORD b,DWORD c){
    char z[16]; trace_line("XUserSetContext"); append_text("O134 SETCTX user=");u32hex(z,a);append_text(z);append_text(" id=");u32hex(z,b);append_text(z);append_text(" value=");u32hex(z,c);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);return 0;
}
EXPORT DWORD STDCALL XUserSetContextEx(DWORD a,DWORD b,DWORD c,void*d){
    static DWORD lastB=0xFFFFFFFFUL,lastC=0xFFFFFFFFUL;char z[16];trace_line("XUserSetContextEx");
    if(b!=0x00008001UL || b!=lastB || c!=lastC){append_text("O135 SETCTXEX user=");u32hex(z,a);append_text(z);append_text(" id=");u32hex(z,b);append_text(z);append_text(" value=");u32hex(z,c);append_text(z);append_text(" ov=");u32hex(z,(DWORD)(ULONG_PTR)d);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);lastB=b;lastC=c;}return 0;
}
EXPORT DWORD STDCALL XUserSetPropertyEx(DWORD a,DWORD b,DWORD c,const void*d,void*e){
    char z[16]; trace_line("XUserSetPropertyEx");
    if(g_mh12_active){mh12_property_note();}
    else {append_text("O198 SETPROP user=");u32hex(z,a);append_text(z);append_text(" id=");u32hex(z,b);append_text(z);append_text(" cb=");u32hex(z,c);append_text(z);append_text(" data=");u32hex(z,(DWORD)(ULONG_PTR)d);if(d&&c==4){append_text(" value=");u32hex(z,*(const DWORD*)d);append_text(z);}append_text(" ov=");u32hex(z,(DWORD)(ULONG_PTR)e);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);}
    return 0;
}
EXPORT DWORD STDCALL XOnlineGetNatType(void){trace_line("XOnlineGetNatType");return 1;}
typedef struct { XNKID sessionID; XNADDR hostAddress; XNKEY keyExchangeKey; } XSESSION_INFO_LITE;

/* Selector128: real GFWL uses distinct opaque handles for Shadowrun's
   simultaneous party/game sessions.  Selector127 returned one global cookie
   for every XSessionCreate, collapsing those sessions together.  Keep a small
   per-process table of opaque session objects instead. */
#define SR_MAX_SESSIONS 8
typedef struct {
    DWORD magic;
    DWORD active;
    DWORD seq;
    DWORD flags;
    DWORD max_public;
    DWORD max_private;
    ULONGLONG nonce;
    XSESSION_INFO_LITE info;
    DWORD superseded_guest; /* Opaque handle still closing after a later browser selection. */
} SR_SESSION_SLOT;
static SR_SESSION_SLOT g_session_slots[SR_MAX_SESSIONS];
static DWORD g_session_seq;
static int mi_session_active(void){
 for(DWORD i=0;i<SR_MAX_SESSIONS;i++){SR_SESSION_SLOT *s=&g_session_slots[i];
  /* The always-present 0x23 party is not a joined game/lobby. */
  if(s->active&&(s->flags==0x05||s->flags==0x0d||s->flags==0x20||s->flags==0x21||s->flags==0x29||s->flags==0x2d))return 1;
 }return 0;
}

/* selector199.3: dedicated servers use XLocatorServerAdvertise instead of the
   private-match XSessionCreate(0x29/0x2D) advertisement path. Keep a separate
   directory bridge state so the title's 0x23 session remains untouched. */
#define SRD_FLAG_DEDICATED 0x80000023UL
static SR_SESSION_SLOT *g_dedicated_session;
static DWORD g_dedicated_advert_active;
static DWORD g_dedicated_filled_public;
static DWORD g_dedicated_filled_private;
/* selector199.10: preserve the configured dedicated browser capacity.
   Shadowrun advertises 16 slots during dedicated startup, then its native
   in-match locator advertisements drop a9 to 8 (with 7 in XSessionModify
   while one player is present). The browser should continue to show the
   configured server capacity rather than this in-match per-team value. */
static DWORD g_dedicated_capacity_public;
static DWORD g_dedicated_capacity_private;
static DWORD g_dedicated_browser_flags;
static BYTE g_dedicated_vector[12];
/* selector199.9: a real dedicated host advertises a locator XNKID/XNKEY
   distinct from its ordinary 0x23 bootstrap session identity. 199.8 proved
   that the relay had already learned this locator KID from XNetRegisterKey,
   while our directory row incorrectly returned the 0x23 KID. Preserve the
   native locator identity so clients connect to the same secure/game session
   that Shadowrun dedicated actually advertised. */
static DWORD g_dedicated_locator_identity_valid;
static XNKID g_dedicated_locator_kid;
static XNKEY g_dedicated_locator_key;
static char g_dedicated_name[32];
static char g_dedicated_map[32];
static char g_dedicated_type[24];

static int xnkid_nonzero(const XNKID *id){
    if(!id)return 0;
    for(int i=0;i<8;i++)if(id->ab[i])return 1;
    return 0;
}
static SR_SESSION_SLOT *session_from_handle(HANDLE h){
    for(DWORD i=0;i<SR_MAX_SESSIONS;i++)
        if(g_session_slots[i].active && h==(HANDLE)&g_session_slots[i])return &g_session_slots[i];
    return 0;
}
static SR_SESSION_SLOT *session_alloc(void){
    for(DWORD i=0;i<SR_MAX_SESSIONS;i++){
        if(!g_session_slots[i].active){
            SR_SESSION_SLOT *s=&g_session_slots[i];
            mem_zero(s,sizeof(*s));
            s->magic=0x53525353UL; /* 'SRSS' */
            s->active=1;
            s->seq=++g_session_seq;
            if(!s->seq)s->seq=++g_session_seq;
            return s;
        }
    }
    return 0;
}
static void session_make_identity(SR_SESSION_SLOT *s,DWORD tag){
    DWORD seq=s?s->seq:1;
    if(!s)return;
    s->nonce = 0x5352414E00000000ULL | ((ULONGLONG)(tag&0xFFFFUL)<<16) | (ULONGLONG)(seq&0xFFFFUL);
    mem_zero(&s->info,sizeof(s->info));
    s->info.sessionID.ab[0]='S';
    s->info.sessionID.ab[1]='R';
    s->info.sessionID.ab[2]=(BYTE)tag;
    s->info.sessionID.ab[3]=(BYTE)(tag>>8);
    s->info.sessionID.ab[4]=(BYTE)seq;
    s->info.sessionID.ab[5]=(BYTE)(seq>>8);
    s->info.sessionID.ab[6]=(BYTE)(tag>>16);
    s->info.sessionID.ab[7]=(BYTE)(tag>>24);
    for(int i=0;i<16;i++){
        DWORD x=tag ^ (0x9E3779B9UL*(DWORD)(i+1)) ^ (seq*0x7F4A7C15UL);
        x ^= x>>13; x *= 0x85EBCA6BUL; x ^= x>>16;
        s->info.keyExchangeKey.ab[i]=(BYTE)(x>>(8*(i&3)));
    }
    XNetGetTitleXnAddr(&s->info.hostAddress);
}
static void trace_session_create_detail(DWORD flags,SR_SESSION_SLOT *s,int preserved){
    char b[16];
    append_text("XSessionCreate_DETAIL flags="); u32hex(b,flags); append_text(b);
    append_text(" handle="); u32hex(b,(DWORD)(ULONG_PTR)(s?(HANDLE)s:0)); append_text(b);
    append_text(" seq="); u32hex(b,s?s->seq:0); append_text(b);
    append_text(" preserved_remote="); u32hex(b,preserved?1:0); append_text(b);
    append_text("\r\n");
}
static void trace_session_handle_detail(const char *name,HANDLE h){
    SR_SESSION_SLOT *s=session_from_handle(h); char b[16];
    append_text(name); append_text(" handle="); u32hex(b,(DWORD)(ULONG_PTR)h); append_text(b);
    append_text(" seq="); u32hex(b,s?s->seq:0); append_text(b); append_text("\r\n");
}

static int srd_is_live_match(const SR_SESSION_SLOT *s){ return s && (s->flags==0x00000029UL || s->flags==0x0000002DUL); }
static SR_SESSION_SLOT *srd_find_dedicated_base_session(void){
    SR_SESSION_SLOT *best=0;
    for(DWORD i=0;i<SR_MAX_SESSIONS;i++){
        SR_SESSION_SLOT *s=&g_session_slots[i];
        if(!s->active)continue;
        /* Dedicated mode creates one normal host/bootstrap session with 0x23
           before calling XLocatorServerAdvertise. Prefer the newest one. */
        if(s->flags==0x00000023UL && (!best || s->seq>best->seq))best=s;
    }
    return best;
}

/* selector198.11 mapping retained from the complete in-game pass over every
   selectable map/game-mode combination. IDs 0..20 are the title's own combo
   numbers; the wire stores combo_id << 5 across QoS bytes 15..16. */
static const char *srd_combo_map_name(DWORD id){
    switch(id){
        case 0: case 9:  return "Dig Site";
        case 1: case 10: return "Favela";
        case 2: case 11: return "Lobby";
        case 3: case 12: return "Maelstrom";
        case 4: case 13: return "Nerve Center";
        case 5: case 14: return "Pinnacle";
        case 6: case 15: return "Poco";
        case 7: case 16: return "Power Station";
        case 8: case 17: return "Temple Grounds";
        case 18: return "Poco (Small)";
        case 19: return "Lobby (Small)";
        case 20: return "Nerve Center (Small)";
        default: return 0;
    }
}
static const char *srd_combo_game_type(DWORD id){
    if(id==0 || id==6 || id==7 || id==8)return "Raid";
    if(id>=1 && id<=5)return "Extraction";
    if(id>=9 && id<=20)return "Attrition";
    return 0;
}

static void srd_pack_session_packet(BYTE *pkt,DWORD op,const SR_SESSION_SLOT *s){
    mem_zero(pkt,SRD_PACKET_BYTES);wr32le(pkt+0,SRD_MAGIC_REQ);wr32le(pkt+4,op);wr32le(pkt+8,SRD_VERSION);
    wr32le(pkt+12,s?(s->flags|(g_host_installed?0x20000000UL:0)|(g_host_protected?HOST_DIR_PASSWORD:0)):0);wr32le(pkt+16,local_instance_tag());wr32le(pkt+20,s?s->max_public:0);wr32le(pkt+24,s?s->max_private:0);
    wr64le(pkt+28,s?s->nonce:0);if(s)memcpy(pkt+36,&s->info,60);
    if(g_srd_cfg.advertise_ip){*(DWORD*)(pkt+44)=g_srd_cfg.advertise_ip;*(DWORD*)(pkt+48)=g_srd_cfg.advertise_ip;}
    if(g_srd_cfg.advertise_port_net)*(WORD*)(pkt+52)=g_srd_cfg.advertise_port_net;
    str_copy_n((char*)pkt+96,g_srd_cfg.name,32);
    pmn1_pack(pkt,g_srd_cfg.name);
    {
        const char *live_map=g_srd_live_combo_valid?srd_combo_map_name(g_srd_live_combo_id):0;
        const char *live_type=g_srd_live_combo_valid?srd_combo_game_type(g_srd_live_combo_id):0;
        str_copy_n((char*)pkt+128,live_map?live_map:g_srd_cfg.map_name,32);
        /* PMN1 uses bytes 160..175 for default private-name metadata. */
        str_copy_n((char*)pkt+176,live_type?live_type:g_srd_cfg.game_type,24);
    }
}
static void srd_register_session(SR_SESSION_SLOT *s,const char *why){
    BYTE pkt[SRD_PACKET_BYTES];char z[16];if(!srd_is_live_match(s))return;srd_load_config();if(!g_srd_cfg.enabled)return;
    g_online_host_kid_active=1;copy_kid8(g_online_host_kid,s->info.sessionID.ab);host_session_start(s->info.sessionID.ab);
    if(g_game_socket==INVALID_SOCKET){append_text("O135 DIRREGISTER no-game-socket seq=");u32hex(z,s->seq);append_line(z);return;}
    if(!g_srd_cfg.advertise_ip&&!g_stun_public_active&&!g_stun_pending)stun_send_binding();
    srd_pack_session_packet(pkt,SRD_OP_REGISTER,s);
    if(!g_srd_cfg.advertise_ip&&g_stun_public_active)stun_patch_register(pkt);
    memcpy(g_stun_last_register,pkt,sizeof(pkt));g_stun_last_register_valid=1;
    append_text("O135 DIRREGISTER seq=");u32hex(z,s->seq);append_text(z);append_text(" flags=");u32hex(z,s->flags);append_text(z);append_text(" why=");append_text(why?why:"?");append_text(" sent=");u32hex(z,(DWORD)srd_send_packet_on(g_game_socket,pkt,sizeof(pkt)));append_line(z);
}

static void srd_wide_to_ascii(char *dst,DWORD cap,const WCHAR16 *src,DWORD cch){
    DWORD i=0,chars=cch;if(!dst||!cap)return;dst[0]=0;if(!src)return;
    if(chars>cap-1)chars=cap-1;
    while(i<chars && src[i]){WCHAR16 w=src[i];dst[i]=(w<0x80)?(char)w:'?';i++;}
    dst[i]=0;
}
static void srd_capture_dedicated_properties(DWORD count,const XUSER_PROPERTY_LITE *props){
    char z[16],txt[96];
    if(!props)return;if(count>32)count=32;
    for(DWORD i=0;i<count;i++){
        const XUSER_PROPERTY_LITE *p=&props[i];DWORD id=p->dwPropertyId;BYTE type=p->value.type;txt[0]=0;
        append_text("O208 DEDIPROP idx=");u32hex(z,i);append_text(z);append_text(" id=");u32hex(z,id);append_text(z);append_text(" type=");u32hex(z,(DWORD)type);append_text(z);
        { const DWORD *rw=(const DWORD*)p; append_text(" raw="); for(DWORD k=0;k<6;k++){u32hex(z,rw[k]);append_text(z);if(k!=5)append_text(",");} }
        if(type==4 && p->value.string.pwszData && p->value.string.cbData){
            srd_wide_to_ascii(txt,sizeof(txt),p->value.string.pwszData,p->value.string.cbData);
            append_text(" text=");append_text(txt);
            if(id==0x40008225UL && txt[0])str_copy_n(g_dedicated_name,txt,sizeof(g_dedicated_name));
            if(id==0x40008227UL){DWORD n=p->value.string.cbData*2UL;if(n>12)n=12;mem_zero(g_dedicated_vector,sizeof(g_dedicated_vector));memcpy(g_dedicated_vector,p->value.string.pwszData,n);}
        }else if(type==1){
            append_text(" value=");u32hex(z,(DWORD)p->value.nData);append_text(z);
            if(id==0x10008207UL)g_dedicated_browser_flags=(DWORD)p->value.nData;
        }
        append_text("\r\n");
    }
}
static void srd_pack_dedicated_packet(BYTE *pkt,DWORD op,const SR_SESSION_SLOT *s){
    const char *map=0,*type=0;
    srd_pack_session_packet(pkt,op,s);
    /* XSESSION_INFO_LITE is { XNKID[8], XNADDR[36], XNKEY[16] } and begins
       at directory packet +36. Dedicated locator enumeration must return the
       XNKID/XNKEY passed to XLocatorServerAdvertise, not the unrelated 0x23
       bootstrap session identity. Keep the bootstrap XNADDR in the middle. */
    if(g_dedicated_locator_identity_valid){
        memcpy(pkt+36,g_dedicated_locator_kid.ab,8);
        memcpy(pkt+80,g_dedicated_locator_key.ab,16);
    }
    wr32le(pkt+12,SRD_FLAG_DEDICATED);
    wr32le(pkt+20,g_dedicated_capacity_public?g_dedicated_capacity_public:(s?s->max_public:0));
    wr32le(pkt+24,g_dedicated_capacity_private?g_dedicated_capacity_private:(s?s->max_private:0));
    str_copy_n((char*)pkt+96,g_dedicated_name[0]?g_dedicated_name:"Shadowrun Dedicated Server",32);
    if(g_srd_live_combo_valid){map=srd_combo_map_name(g_srd_live_combo_id);type=srd_combo_game_type(g_srd_live_combo_id);}
    if(!map && g_dedicated_map[0])map=g_dedicated_map;
    if(!type && g_dedicated_type[0])type=g_dedicated_type;
    if(map)str_copy_n((char*)pkt+128,map,32);
    /* selector199.6: 16 bytes that were previously reserved now carry only
       dedicated locator identity metadata, overwriting any PMN1 private metadata. */
    wr32le(pkt+160,g_dedicated_browser_flags?g_dedicated_browser_flags:0x0000001CUL);
    memcpy(pkt+164,g_dedicated_vector,12);
    if(type)str_copy_n((char*)pkt+176,type,24);
    /* selector199.12: carry the dedicated title's authoritative live occupancy
       in previously unused tail bytes. FIL1 distinguishes a real zero-player
       value from older packets whose reserved tail is simply zero. */
    wr32le(pkt+200,g_dedicated_filled_public);
    wr32le(pkt+204,g_dedicated_filled_private);
    wr32le(pkt+208,0x314C4946UL); /* "FIL1" little-endian */
    {
        DWORD lip=srd_local_route_ip();
        if(lip){
            wr32le(pkt+212,0x314E414CUL); /* "LAN1" little-endian */
            wr32le(pkt+216,lip);
            pkt[220]=(BYTE)g_game_port_net;pkt[221]=(BYTE)(g_game_port_net>>8);
        }
    }
}
static void srd_register_dedicated(const char *why){
    BYTE pkt[SRD_PACKET_BYTES];char z[16];SR_SESSION_SLOT *s=g_dedicated_session;
    int lease_only=(why&&why[0]=='h'&&why[1]=='e'&&why[2]=='a'&&why[3]=='r'&&why[4]=='t');
    if(!g_dedicated_advert_active||!s||!s->active)return;srd_load_config();if(!g_srd_cfg.enabled)return;
    /* HOST17: a periodic directory lease renewal must be transport-only.
       HOST16 reused the full dedicated registration path from a background
       thread; that path also re-announced the SR76 host SID and forced HELLOs
       across active mesh sessions. Live dedicated joins regressed into an
       endless loading/relay loop. Preserve all full registration side effects
       for locator-advertise/lobby/metadata changes, but heartbeat renewals only
       republish the already-established directory record. */
    if(!lease_only){
        g_online_host_active=1;g_online_host_kid_active=1;
        if(g_dedicated_locator_identity_valid){
            copy_kid8(g_online_host_kid,g_dedicated_locator_kid.ab);
            sr176_note_host_sid(&g_dedicated_locator_kid);
        }else copy_kid8(g_online_host_kid,s->info.sessionID.ab);
    }
    if(g_game_socket==INVALID_SOCKET){append_line("O208 DEDIREG no-game-socket");return;}
    if(!g_srd_cfg.advertise_ip&&!g_stun_public_active&&!g_stun_pending)stun_send_binding();
    srd_pack_dedicated_packet(pkt,SRD_OP_REGISTER,s);
    if(!g_srd_cfg.advertise_ip&&g_stun_public_active)stun_patch_register(pkt);
    if(!lease_only){memcpy(g_stun_last_register,pkt,sizeof(pkt));g_stun_last_register_valid=1;}
    append_text("O213 DEDIREG_ID kid0=");u32hex(z,rd32le(pkt+36));append_text(z);append_text(" kid1=");u32hex(z,rd32le(pkt+40));append_text(z);append_text(" locator=");u32hex(z,g_dedicated_locator_identity_valid);append_line(z);
    append_text("O208 DEDIREG seq=");u32hex(z,s->seq);append_text(z);append_text(" slots=");u32hex(z,g_dedicated_capacity_public?g_dedicated_capacity_public:s->max_public);append_text(z);append_text("/");u32hex(z,g_dedicated_capacity_private?g_dedicated_capacity_private:s->max_private);append_text(z);append_text(" filled=");u32hex(z,g_dedicated_filled_public);append_text(z);append_text("/");u32hex(z,g_dedicated_filled_private);append_text(z);append_text(" name=");append_text(g_dedicated_name[0]?g_dedicated_name:"Shadowrun Dedicated Server");append_text(" why=");append_text(why?why:"?");append_text(" sent=");u32hex(z,(DWORD)srd_send_packet_on(g_game_socket,pkt,sizeof(pkt)));append_line(z);
    /* HOST18 / 199.22.37: HOST17 correctly made dedicated heartbeat renewals
       lease-only, but that also stopped refreshing the SR76 host peer. The
       directory match lease is 60s while mesh peers expire after 45s, so a
       healthy dedicated listing could outlive its relay destination and every
       client relay DATA frame would be dropped as unknown-dst. Refresh only
       this dedicated SID's HELLO on the existing game socket. Do not call
       sr176_note_host_sid()/sr176_hello_all(), do not touch STUN cache, and do
       not mutate host/session state. */
    if(lease_only && g_dedicated_locator_identity_valid)
        sr176_ensure_hello(g_game_socket,g_dedicated_locator_kid.ab,1);
}
static void srd_unregister_dedicated(void){
    BYTE pkt[SRD_PACKET_BYTES];char z[16];SR_SESSION_SLOT *s=g_dedicated_session;
    if(!g_dedicated_advert_active||!s||!s->active)return;srd_load_config();
    if(g_srd_cfg.enabled&&g_game_socket!=INVALID_SOCKET){srd_pack_dedicated_packet(pkt,SRD_OP_UNREGISTER,s);append_text("O208 DEDIUNREG sent=");u32hex(z,(DWORD)srd_send_packet_on(g_game_socket,pkt,sizeof(pkt)));append_line(z);}
    g_dedicated_advert_active=0;g_dedicated_session=0;g_online_host_active=0;g_online_host_kid_active=0;
    g_dedicated_locator_identity_valid=0;g_dedicated_capacity_public=0;g_dedicated_capacity_private=0;mem_zero(&g_dedicated_locator_kid,sizeof(g_dedicated_locator_kid));mem_zero(&g_dedicated_locator_key,sizeof(g_dedicated_locator_key));
}
/* Decode the title's live lobby combo and immediately republish hosted
   directory metadata when it changes. This touches directory advertisement
   only; selector197 gameplay routing and the QoS payload itself are unchanged. */
static void srd_live_metadata_update_from_qos(const BYTE *b,DWORD cb,DWORD flags){
    DWORD packed,id,changed; const char *map,*type; char z[16];
    if(!b||cb!=0x19UL||flags!=0x04UL)return;
    packed=(DWORD)b[15]|((DWORD)b[16]<<8);
    id=(packed>>5)&0x1FUL;
    map=srd_combo_map_name(id);type=srd_combo_game_type(id);
    if(!map||!type){
        append_text("O205 LIVEMETA unknown_combo=");u32hex(z,id);append_line(z);
        return;
    }
    changed=(!g_srd_live_combo_valid||g_srd_live_combo_id!=id)?1UL:0UL;
    g_srd_live_combo_valid=1;g_srd_live_combo_id=id;
    append_text("O205 LIVEMETA combo=");u32hex(z,id);append_text(z);append_text(" map=");append_text(map);append_text(" type=");append_text(type);append_text(" changed=");u32hex(z,changed);append_line(z);
    if(changed){
        for(DWORD i=0;i<SR_MAX_SESSIONS;i++)
            if(g_session_slots[i].active&&srd_is_live_match(&g_session_slots[i]))
                srd_register_session(&g_session_slots[i],"lobby");
        if(g_dedicated_advert_active)srd_register_dedicated("lobby");
    }
}

static DWORD g_srd_directory_heartbeat_tick;
static void srd_directory_heartbeat_tick(void){
    DWORD now;
    if(!pGetTickCount)init_kernel();
    now=pGetTickCount?pGetTickCount():0;
    if(!now)return;
    if(g_srd_directory_heartbeat_tick && (DWORD)(now-g_srd_directory_heartbeat_tick)<10000UL)return;
    g_srd_directory_heartbeat_tick=now;
    /* HOST16: all actively advertised Internet hosts renew the same directory
       lease. The shared 10-second gate is called both from the retail frame path
       and from a lightweight worker so headless dedicated servers cannot lose
       their listing merely because they stop calling XLiveInput/XLiveRender. */
    for(DWORD i=0;i<SR_MAX_SESSIONS;i++){
        SR_SESSION_SLOT *s=&g_session_slots[i];
        if(s->active&&srd_is_live_match(s))srd_register_session(s,"heartbeat");
    }
    if(g_dedicated_advert_active)srd_register_dedicated("heartbeat");
}

static DWORD g_srd_heartbeat_worker_started;
static DWORD STDCALL srd_heartbeat_worker(void *unused){
    (void)unused;
    for(;;){
        if(!pSleep)break;
        pSleep(1000UL);
        srd_directory_heartbeat_tick();
    }
    return 0;
}
static void srd_heartbeat_worker_start(void){
    HANDLE h;
    if(g_srd_heartbeat_worker_started)return;
    if(!pCreateThread||!pSleep)init_kernel();
    if(!pCreateThread||!pSleep){append_line("HOST16 heartbeat worker unavailable");return;}
    h=pCreateThread(0,0,srd_heartbeat_worker,0,0,0);
    if(h && (LONG)(ULONG_PTR)h!=-1){
        g_srd_heartbeat_worker_started=1;
        append_line("HOST16 heartbeat worker started");
        if(pCloseHandle)pCloseHandle(h);
    }else append_line("HOST16 heartbeat worker start failed");
}

static void srd_unregister_session(SR_SESSION_SLOT *s){
    BYTE pkt[SRD_PACKET_BYTES];char z[16];DWORD i,sent=0;if(!srd_is_live_match(s))return;srd_load_config();if(!g_srd_cfg.enabled||g_game_socket==INVALID_SOCKET)return;
    srd_pack_session_packet(pkt,SRD_OP_UNREGISTER,s);
    /* HOST11: a private host listing is controlled by one small UDP datagram.
       Send three identical idempotent unregisters on normal teardown so a
       single lost datagram does not leave a ghost browser row.  Also invalidate
       the delayed-STUN register cache for this exact session before sending: a
       late STUN response must never replay a REGISTER after XSessionDelete. */
    if(g_stun_last_register_valid&&kid_bytes_equal(g_stun_last_register+36,s->info.sessionID.ab))g_stun_last_register_valid=0;
    for(i=0;i<3;i++)if(srd_send_packet_on(g_game_socket,pkt,sizeof(pkt)))sent++;
    append_text("O135 DIRUNREGISTER seq=");u32hex(z,s->seq);append_text(z);append_text(" attempts=00000003 sent=");u32hex(z,sent);append_line(z);
}

static void complete_xoverlapped(void *overlapped);
EXPORT DWORD STDCALL XSessionStart(HANDLE h,DWORD f,void*o){
    trace_line("XSessionStart");
    trace_session_handle_detail("XSessionStart_HANDLE",h);
    {SR_SESSION_SLOT *ss=session_from_handle(h); if(ss)srd_register_session(ss,"start");}
    (void)f;
    if(o){
        arm_session_start_async(o);
        return 997; /* ERROR_IO_PENDING */
    }
    trace_line("XSessionStart_OK");
    return ERROR_SUCCESS;
}
EXPORT DWORD STDCALL XSessionEnd(HANDLE h,void*o){
    trace_line("XSessionEnd");
    fov_session_reset("XSessionEnd");
    guide72_session_note("XSessionEnd");
    trace_session_handle_detail("XSessionEnd_HANDLE",h);
    if(o){
        complete_xoverlapped(o);
        return 997;
    }
    return ERROR_SUCCESS;
}
static void reset_browser_session(void){
    dj15_summary();
    cn_lan_invalidate();
    fov_session_reset("XSessionDelete");host_client_cancel();
    guide72_session_note("XSessionDelete");
    if(g_auto_relay_candidate||g_auto_relay_fallback||g_relay_peer_active){
        auto_relay_session_reset();
        append_line("O218 DEDIRELAY reset on XSessionDelete; next join starts direct-first");
    }
    if(g_menu_browser_flow){
        /* MENU7: failed/aborted Dedicated Server joins can tear down before
           g_remote_dedicated_active is armed. Normalize the selector for any
           flow launched from our Server Browser, then clear the flow marker. */
        menu_mode(0);
        g_menu_return_pending=1;
        g_menu_browser_flow=0;
        m109_atomic_line("MENU7 BROWSER_RETURN restoring MULTIPLAYER mode");
    }
    if(g_remote_dedicated_active){
        /* MENU2: the retail Dedicated Server flow leaves the title in Public
           Match mode.  Restore the private/multiplayer selector before the
           game chooses its post-session return scene. */
        menu_mode(0);
        m109_atomic_line("MENU2 DEDICATED_RETURN restoring MULTIPLAYER mode");
        g_remote_dedicated_active=0;
        g_remote_dedicated_kid_valid=0;
        mem_zero(&g_remote_dedicated_kid,sizeof(g_remote_dedicated_kid));
#ifdef SR_SELECTOR184
        m184_dedi_remote_reset();
#endif
        append_line("O210 DEDICLIENT cleared on XSessionDelete");
        append_line("O217 DEDICLIENT remote-member tracking cleared");
    }

}

EXPORT DWORD STDCALL XSessionDelete(HANDLE h,void*o){
    rules_guest_end(h);
    if(dedicated_guest_delete(h))reset_browser_session();
    trace_line("XSessionDelete");
    /* MENU2 responsiveness: the old RE diagnostics synchronously printed
       thousands of selector/connection rows here. append_text opens/seeks/
       writes/closes the trace file for every fragment, so a normal lobby
       teardown could visibly stall the UI. Keep the instrumentation itself
       available, but do not bulk-dump it on ordinary session deletion. */
    g_m46_n=0;
    g_m43_n=0;
    m109_atomic_line("MENU2 SESSION_DELETE quiet diagnostic path");
    { SR_SESSION_SLOT *ss=session_from_handle(h); trace_session_handle_detail("XSessionDelete_HANDLE",h); if(ss){if(ss->flags==0x00000021UL)g_systemlink_host_active=0;if(ss->flags==0x00000020UL)sl_join_clear();if(ss->flags==0x00000029UL || ss->flags==0x0000002DUL){g_online_host_active=0;g_online_host_kid_active=0;host_session_reset();}srd_unregister_session(ss);ss->active=0;} }
    if(o){
        complete_xoverlapped(o);
        return 997;
    }
    return ERROR_SUCCESS;
}

/* Loader satisfaction only. Do not call until its real signature is mapped. */
EXPORT DWORD CDECL GenericStub(void){trace_line("GenericStub");return 0;}
EXPORT DWORD CDECL Stub_5022(void){trace_line("Stub_5022");return 0;}
EXPORT DWORD CDECL Stub_5024(void){trace_line("Stub_5024");return 0;}
EXPORT DWORD STDCALL XLiveSecureLoadLibraryW(const unsigned short *path, DWORD flags, HMODULE *out){trace_line("XLiveSecureLoadLibraryW");(void)path;(void)flags;if(out)*out=0;return 0x80070032UL;}
EXPORT DWORD CDECL Stub_5214(void){trace_line("Stub_5214");return 0;}
/* Final overlay block, also records any native action that still arrives. */
EXPORT __declspec(naked) DWORD STDCALL XShowGuideUI(DWORD userIndex){__asm{
    pushfd
    pushad
    mov ebx,esp
    sub esp,528
    and esp,-16
    fxsave [esp]
    cld
    push dword ptr [ebx+36]
    push dword ptr [ebx+40]
    push esi
    call guide72_unexpected_press
    add esp,12
    fxrstor [esp]
    mov esp,ebx
    popad
    popfd
    xor eax,eax
    ret 4
}}
/* selector199.4: keep native Locator diagnostic. 199.3 proved that
   packet transport reaches the dedicated host, but the title then enters a
   mismatched GameConnection/PartyConnection path. Capture the exact native
   locator callsite and pointer-shaped arguments before changing semantics. */
static DWORD g_m1993_advdiag_once;
static void m1993_dump_mem(const char *tag,DWORD addr,DWORD bytes){
    BYTE raw[96];char line[900],*q;DWORD n,i;
    if(!addr)return;if(bytes>sizeof(raw))bytes=sizeof(raw);n=bytes;
    if(!m119_read(addr,raw,n)){q=line;q=m109_cat(q,tag);q=m109_cat(q," addr=");q=m109_hex(q,addr);q=m109_cat(q," unreadable");*q=0;m109_atomic_line(line);return;}
    q=line;q=m109_cat(q,tag);q=m109_cat(q," addr=");q=m109_hex(q,addr);q=m109_cat(q," bytes=");q=m109_hex(q,n);q=m109_cat(q," data=");
    for(i=0;i<n;i++){static const char hx[]="0123456789ABCDEF";*q++=hx[raw[i]>>4];*q++=hx[raw[i]&15];if(i+1<n)*q++=' ';if((DWORD)(q-line)>840)break;}*q=0;m109_atomic_line(line);
}
static void m1993_advdiag(DWORD ret,const DWORD *v,void *ov){
    BYTE *exe=(BYTE*)find_module("Shadowrun.exe");DWORD base=(DWORD)(ULONG_PTR)exe;char b[220],*q;
    if(g_m1993_advdiag_once++)return;
    q=b;q=m109_cat(q,"O209 ADV_NATIVE ret=");q=m109_hex(q,ret);q=m109_cat(q," rva=");q=m109_hex(q,(base&&ret>=base)?ret-base:0);*q=0;m109_atomic_line(b);
    if(base && ret>=base+0xC0){m1993_dump_mem("O209 CALLSITE_A",ret-0xC0,96);m1993_dump_mem("O209 CALLSITE_B",ret-0x60,96);}
    /* a4/a6/a7/a8/a14/overlapped were pointer-shaped in both observed dedicated runs. */
    m1993_dump_mem("O209 A4",v[3],64);
    m1993_dump_mem("O209 A6",v[5],64);
    m1993_dump_mem("O209 A7",v[6],96);
    m1993_dump_mem("O209 A8",v[7],96);
    m1993_dump_mem("O209 PROPS",v[13],96);
    m1993_dump_mem("O209 OV",(DWORD)(ULONG_PTR)ov,64);
    /* Install only on a process that actually advertises a dedicated server.
       M120 is now an intentionally narrow dedicated-only guard: 199.3 observed
       the exact PartyConnection RTTI + null GameConnection cast immediately before
       the crash. M121/M124 remain observer-only; M122/M125 still reject nothing. */
    install_m120();install_m121();install_m124();
    append_line("O209 dedicated M120 guard active; M121/M124 installed, M122/M125 remain gated to remote dedicated selection");
}

/* Shadowrun Patch 3 locator ABI, mapped from direct callsites. */
EXPORT DWORD STDCALL XLocatorServerAdvertise(
    DWORD a1,DWORD a2,DWORD a3,DWORD a4,DWORD a5,
    DWORD a6,DWORD a7,DWORD a8,DWORD a9,DWORD a10,
    DWORD a11,DWORD a12,DWORD a13,DWORD a14,void *overlapped)
{
    char z[16]; DWORD v[14]={a1,a2,a3,a4,a5,a6,a7,a8,a9,a10,a11,a12,a13,a14};
    trace_line("XLocatorServerAdvertise");
    append_text("O134 ADVERTISE caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_text(z);
    for(int i=0;i<14;i++){append_text(" a"); if(i<9){char c[2]={(char)('1'+i),0};append_text(c);}else{append_text(i==9?"10":i==10?"11":i==11?"12":i==12?"13":"14");} append_text("=");u32hex(z,v[i]);append_text(z);} append_text(" ov=");u32hex(z,(DWORD)(ULONG_PTR)overlapped);append_line(z);
    m1993_advdiag((DWORD)(ULONG_PTR)__builtin_return_address(0),v,overlapped);
    /* In Shadowrun dedicated mode, the call arrives after the title has created
       its 0x23 host/bootstrap session. a9..a12 are the slot counters and
       a13/a14 are the advertised XUSER_PROPERTY array (12 properties here). */
    g_dedicated_session=srd_find_dedicated_base_session();
    g_dedicated_filled_public=a11;g_dedicated_filled_private=a12;
    /* Patch-3 callsite disassembly confirms the by-value locator identity:
         a3/a4  = XNKID (8 bytes)
         a5-a8  = XNKEY (16 bytes)
       In the 199.8 trace a3/a4 was FFFFFFFF:E43D5300, exactly matching the
       pre-advertise SR76 session learned from XNetRegisterKey. This is not the
       0x23 session KID (5352....), so returning the latter made client and host
       instantiate different connection classes. */
    wr32le(g_dedicated_locator_kid.ab+0,a3);
    wr32le(g_dedicated_locator_kid.ab+4,a4);
    wr32le(g_dedicated_locator_key.ab+0,a5);
    wr32le(g_dedicated_locator_key.ab+4,a6);
    wr32le(g_dedicated_locator_key.ab+8,a7);
    wr32le(g_dedicated_locator_key.ab+12,a8);
    g_dedicated_locator_identity_valid=xnkid_nonzero(&g_dedicated_locator_kid)?1:0;
    append_text("O213 LOCATOR_ID kid0=");u32hex(z,a3);append_text(z);append_text(" kid1=");u32hex(z,a4);append_text(z);
    append_text(" key0=");u32hex(z,a5);append_text(z);append_text(" key1=");u32hex(z,a6);append_text(z);
    append_text(" key2=");u32hex(z,a7);append_text(z);append_text(" key3=");u32hex(z,a8);append_text(z);
    append_text(" valid=");u32hex(z,g_dedicated_locator_identity_valid);append_line(z);
    if(g_dedicated_locator_identity_valid)sr176_note_host_sid(&g_dedicated_locator_kid);
    if(g_dedicated_session){
        if(a9>g_dedicated_capacity_public)g_dedicated_capacity_public=a9;
        if(a10>g_dedicated_capacity_private)g_dedicated_capacity_private=a10;
        g_dedicated_session->max_public=a9;g_dedicated_session->max_private=a10;
        g_dedicated_advert_active=1;
        srd_capture_dedicated_properties(a13,(const XUSER_PROPERTY_LITE*)(ULONG_PTR)a14);
        append_text("O208 DEDIADVERTISE base_seq=");u32hex(z,g_dedicated_session->seq);append_text(z);append_text(" maxPub=");u32hex(z,a9);append_text(z);append_text(" maxPriv=");u32hex(z,a10);append_text(z);append_text(" filledPub=");u32hex(z,a11);append_text(z);append_text(" filledPriv=");u32hex(z,a12);append_text(z);append_text(" browserCap=");u32hex(z,g_dedicated_capacity_public);append_text(z);append_text("/");u32hex(z,g_dedicated_capacity_private);append_line(z);
        srd_register_dedicated("locator-advertise");
    }else append_line("O208 DEDIADVERTISE no-0x23-session");
    if(overlapped){ complete_xoverlapped(overlapped); return 997; }
    return ERROR_SUCCESS;
}

EXPORT DWORD STDCALL XLocatorServerUnAdvertise(DWORD serviceId,void *overlapped){
    char z[16]; trace_line("XLocatorServerUnAdvertise"); append_text("O134 UNADVERTISE service=");u32hex(z,serviceId);append_text(z);append_text(" ov=");u32hex(z,(DWORD)(ULONG_PTR)overlapped);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);
    srd_unregister_dedicated();
    if(overlapped){ complete_xoverlapped(overlapped); return 997; }
    return ERROR_SUCCESS;
}

EXPORT DWORD STDCALL XLocatorGetServiceProperty(
    DWORD serviceId,DWORD propertyCount,void *properties,void *overlapped)
{
    char z[16]; trace_line("XLocatorGetServiceProperty"); append_text("O134 GETSERVICEPROP service=");u32hex(z,serviceId);append_text(z);append_text(" count=");u32hex(z,propertyCount);append_text(z);append_text(" props=");u32hex(z,(DWORD)(ULONG_PTR)properties);append_text(z);append_text(" ov=");u32hex(z,(DWORD)(ULONG_PTR)overlapped);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);
    if(overlapped){ complete_xoverlapped(overlapped); return 997; }
    return ERROR_SUCCESS;
}

EXPORT DWORD STDCALL XLocatorCreateServerEnumerator(
    DWORD serviceId,
    DWORD maxItems,
    DWORD requiredPropertyCount,
    const DWORD *requiredPropertyIds,
    DWORD filterPropertyCount,
    const void *filterProperties,
    DWORD sortPropertyCount,
    const void *sortProperties,
    DWORD *bufferBytes,
    HANDLE *outEnum)
{
    trace_line("XLocatorCreateServerEnumerator");
    { char z[16]; append_text("O134 CREATEENUM service=");u32hex(z,serviceId);append_text(z);append_text(" max=");u32hex(z,maxItems);append_text(z);append_text(" reqCount=");u32hex(z,requiredPropertyCount);append_text(z);append_text(" reqIds=");u32hex(z,(DWORD)(ULONG_PTR)requiredPropertyIds);append_text(z);append_text(" filterCount=");u32hex(z,filterPropertyCount);append_text(z);append_text(" filters=");u32hex(z,(DWORD)(ULONG_PTR)filterProperties);append_text(z);append_text(" sortCount=");u32hex(z,sortPropertyCount);append_text(z);append_text(" sorts=");u32hex(z,(DWORD)(ULONG_PTR)sortProperties);append_text(z);append_text(" pcb=");u32hex(z,(DWORD)(ULONG_PTR)bufferBytes);append_text(z);append_text(" outEnum=");u32hex(z,(DWORD)(ULONG_PTR)outEnum);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z); }
    (void)serviceId;
    (void)requiredPropertyCount;
    (void)requiredPropertyIds;
    (void)filterPropertyCount;
    (void)filterProperties;
    (void)sortPropertyCount;
    (void)sortProperties;

    /* Shadowrun's browser stores/handles records in 0x280-byte slots.
       We expose enough scratch space for the requested result count, while
       XEnumerate currently returns zero records. */
    if(bufferBytes){
        DWORD n=maxItems ? maxItems : 1;
        if(n>200) n=200;
        *bufferBytes=n*0x280UL;
    }

    if(outEnum){
        /* WSAEVENT is a real Windows event HANDLE, so Shadowrun can safely
           CloseHandle it after enumeration.  Keep only side metadata here. */
        *outEnum=XWSACreateEvent();
        if(!*outEnum) return 8;
        loc_enum_register(*outEnum,maxItems,requiredPropertyCount,requiredPropertyIds);
        {char z[16];DWORD n=requiredPropertyCount;if(n>SR_LOC_PROP_MAX)n=SR_LOC_PROP_MAX;for(DWORD i=0;i<n;i++){DWORD id=requiredPropertyIds?requiredPropertyIds[i]:0;append_text("O137 REQPROP idx=");u32hex(z,i);append_text(z);append_text(" id=");u32hex(z,id);append_text(z);append_text(" type=");u32hex(z,loc_prop_type(id));append_line(z);}}
    }
    {DWORD dc=srd_query_directory();{char z[16];append_text("O137 LOCATOR_DIR count=");u32hex(z,dc);append_line(z);}}
    return ERROR_SUCCESS;
}
EXPORT DWORD STDCALL XLocatorServiceInitialize(void* out8, void* out16){
    trace_line("XLocatorServiceInitialize");
    { char z[16]; append_text("O134 LOCINIT out8=");u32hex(z,(DWORD)(ULONG_PTR)out8);append_text(z);append_text(" out16=");u32hex(z,(DWORD)(ULONG_PTR)out16);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);}
    if(out8){
        BYTE* p=(BYTE*)out8;
        for(int i=0;i<8;i++) p[i]=(BYTE)(0x53u + i*7u);
    }
    if(out16){
        BYTE* p=(BYTE*)out16;
        for(int i=0;i<16;i++) p[i]=(BYTE)(0xA1u ^ (i*11u));
    }
    trace_line("XLocatorServiceInitialize_OK");
    return 0;
}
EXPORT DWORD STDCALL XLocatorServiceUnInitialize(DWORD serviceId){
    trace_line("XLocatorServiceUnInitialize");
    { char z[16]; append_text("O134 LOCUNINIT service=");u32hex(z,serviceId);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);}
    (void)serviceId;
    return ERROR_SUCCESS;
}
EXPORT DWORD STDCALL XLocatorCreateKey(void* serviceInfo, void* locatorState){
    trace_line("XLocatorCreateKey");
    { char z[16]; append_text("O134 LOCKEY serviceInfo=");u32hex(z,(DWORD)(ULONG_PTR)serviceInfo);append_text(z);append_text(" state=");u32hex(z,(DWORD)(ULONG_PTR)locatorState);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);}
    (void)serviceInfo;
    (void)locatorState;
    trace_line("XLocatorCreateKey_OK");
    return 0;
}
EXPORT DWORD CDECL Stub_5252(void){trace_line("Stub_5252");return 0;}
EXPORT DWORD CDECL Stub_5254(void){trace_line("Stub_5254");return 0;}
EXPORT DWORD STDCALL XEnumerate(
    HANDLE hEnum,
    void *buffer,
    DWORD bufferBytes,
    DWORD *itemsReturned,
    void *overlapped)
{
    SR_LOC_ENUM_STATE *le;
    trace_line("XEnumerate");
    { char z[16]; append_text("O134 ENUM h=");u32hex(z,(DWORD)(ULONG_PTR)hEnum);append_text(z);append_text(" buf=");u32hex(z,(DWORD)(ULONG_PTR)buffer);append_text(z);append_text(" bytes=");u32hex(z,bufferBytes);append_text(z);append_text(" returned=");u32hex(z,(DWORD)(ULONG_PTR)itemsReturned);append_text(z);append_text(" ov=");u32hex(z,(DWORD)(ULONG_PTR)overlapped);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);}

    le=loc_enum_find(hEnum);
    if(le){
        DWORD count=0;
        if(le->delivered==0){ count=loc_fill_rows(le,buffer,bufferBytes); }
        else { le->delivered=0; append_line("O162 LOCENUM terminal-empty rearmed"); }
        if(itemsReturned)*itemsReturned=count;
        {char z[16];append_text("O137 LOCENUM rows=");u32hex(z,count);append_text(z);append_text(" delivered_total=");u32hex(z,le->delivered);append_text(z);append_text(" structbytes=");u32hex(z,(DWORD)sizeof(XLOCATOR_SEARCHRESULT_LITE));append_line(z);}
        m140_dump();
        m143_dump();
        if(overlapped){
            DWORD *p=(DWORD*)overlapped;
            p[0]=count?ERROR_SUCCESS:18; /* ERROR_NO_MORE_FILES after first empty batch */
            p[1]=count;
            p[6]=ERROR_SUCCESS;
            trace_line(count?"XEnumerate_LOCATOR_PENDING":"XEnumerate_LOCATOR_DONE");
            return 997;
        }
        return ERROR_SUCCESS;
    }

    /* Non-Locator enumerators (fresh friends/achievements) remain empty. */
    if(itemsReturned) *itemsReturned = 0;
    if(overlapped){
        DWORD *p=(DWORD*)overlapped;
        p[0]=ERROR_SUCCESS;p[1]=0;p[6]=ERROR_SUCCESS;
        trace_line("XEnumerate_PENDING_COMPLETE");
        return 997;
    }
    trace_line("XEnumerate_EMPTY");
    return ERROR_SUCCESS;
}
EXPORT DWORD STDCALL XUserAwardGamerPicture(DWORD userIndex,DWORD pictureId,DWORD flags,void* overlapped){
    trace_line("XUserAwardGamerPicture");
    (void)userIndex;(void)pictureId;(void)flags;(void)overlapped;
    trace_line("XUserAwardGamerPicture_OK");
    return 0;
}
EXPORT DWORD CDECL Stub_5275(void){trace_line("Stub_5275");return 0;}
typedef struct {
    DWORD userIndex;
    DWORD achievementId;
} SR_ACHIEVEMENT;

/* The module definition exports this function by ordinal only. */
DWORD STDCALL XUserWriteAchievements(
    DWORD count, const SR_ACHIEVEMENT *achievements, void *overlapped)
{
    if (count && !achievements) return ERROR_INVALID_PARAMETER;
    if (!overlapped) return ERROR_SUCCESS;

    /* Shadowrun polls this result and supplies an event for the same operation.
       As with the local achievement enumerator, there is no remote service. */
    DWORD *request = (DWORD *)overlapped;
    HANDLE event = (HANDLE)(ULONG_PTR)request[3];
    complete_xoverlapped(overlapped);
    if (event && pSetEvent) pSetEvent(event);
    return 997; /* ERROR_IO_PENDING, completed by the time the game polls. */
}
static DWORD g_achievement_enum_cookie = 0x41434856; /* 'ACHV' */

EXPORT DWORD STDCALL XUserCreateAchievementEnumerator(
    DWORD titleId,
    DWORD userIndex,
    XUID xuid,
    DWORD detailFlags,
    DWORD startingIndex,
    DWORD itemCount,
    DWORD *bufferBytes,
    HANDLE *outEnum)
{
    trace_line("XUserCreateAchievementEnumerator");
    (void)titleId;
    (void)userIndex;
    (void)xuid;
    (void)detailFlags;
    (void)startingIndex;

    if(bufferBytes){
        /* Shadowrun only needs a non-zero allocation before XEnumerate.
           We return a conservative per-item scratch size; XEnumerate writes
           no records for the fresh local profile. */
        DWORD n = itemCount ? itemCount : 1;
        *bufferBytes = n * 0x40;
    }

    if(outEnum) *outEnum = (HANDLE)&g_achievement_enum_cookie;

    trace_line("XUserCreateAchievementEnumerator_OK");
    return ERROR_SUCCESS;
}
EXPORT DWORD STDCALL XUserReadStats(DWORD titleId, DWORD numXuids, const void* xuids, DWORD numSpecs, const void* specs, DWORD* pcbResults, void* pResults, void* overlapped){
    trace_line("XUserReadStats");
    (void)titleId;(void)numXuids;(void)xuids;(void)numSpecs;(void)specs;(void)overlapped;
    if(!pcbResults){ trace_line("XUserReadStats_BADSIZEPTR"); return 87; }
    /* Shadowrun performs the normal two-pass query: first NULL result to get size,
       then a second call with storage. A small zeroed result represents no stored stats yet. */
    if(!pResults){
        *pcbResults = 0x100;
        trace_line("XUserReadStats_SIZE");
        return 122; /* ERROR_INSUFFICIENT_BUFFER */
    }
    {
        DWORD n=*pcbResults;
        BYTE* b=(BYTE*)pResults;
        DWORD i;
        if(n>0x100) n=0x100;
        for(i=0;i<n;i++) b[i]=0;
        *pcbResults=n;
    }
    trace_line("XUserReadStats_OK");
    return 0;
}
static void complete_xoverlapped(void *overlapped){
    /* 32-bit XOVERLAPPED: InternalLow is the completion/status field Shadowrun polls. */
    if(overlapped){
        DWORD *p=(DWORD*)overlapped;
        p[0]=ERROR_SUCCESS;
        p[1]=0;
        /* Leave event/callback/context fields intact; clear extended error at +0x18. */
        p[6]=ERROR_SUCCESS;
    }
}
EXPORT DWORD STDCALL XSessionCreate(DWORD flags,DWORD userIndex,DWORD maxPublic,DWORD maxPrivate,ULONGLONG *nonce,XSESSION_INFO_LITE *info,void *overlapped,HANDLE *outHandle){
    DWORD tag=local_instance_tag();
    SR_SESSION_SLOT *slot;
    int preserve_remote=0;
    trace_line("XSessionCreate");
    { char z[16]; append_text("O134 SESSIONCREATE flags=");u32hex(z,flags);append_text(z);append_text(" user=");u32hex(z,userIndex);append_text(z);append_text(" maxPub=");u32hex(z,maxPublic);append_text(z);append_text(" maxPriv=");u32hex(z,maxPrivate);append_text(z);append_text(" nonce=");u32hex(z,(DWORD)(ULONG_PTR)nonce);append_text(z);append_text(" info=");u32hex(z,(DWORD)(ULONG_PTR)info);append_text(z);append_text(" ov=");u32hex(z,(DWORD)(ULONG_PTR)overlapped);append_text(z);append_text(" outH=");u32hex(z,(DWORD)(ULONG_PTR)outHandle);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);}
    (void)userIndex;(void)maxPublic;(void)maxPrivate;

    slot=session_alloc();
    if(!slot){
        if(outHandle)*outHandle=0;
        append_line("XSessionCreate_NO_FREE_SLOT");
        return 8; /* ERROR_NOT_ENOUGH_MEMORY */
    }
    slot->flags=flags;
    if(flags==0x00000021UL){g_systemlink_host_active=1;g_sl_advert_armed=0;g_sl_advert_real_ip=0;sl_join_clear();}
    if(flags==0x00000020UL){g_sl_join_active=1;g_sl_join_selected=0;g_sl_join_real_ip=0;g_sl_join_game_port=0;}
    if(flags==0x00000029UL || flags==0x0000002DUL){
        g_online_host_active=1;
        /* Shadowrun private matches always enter the lobby at Dig Site / Raid.
           Seed that known default so even the first directory REGISTER is
           accurate before the title emits its first QoS lobby snapshot. */
        g_srd_live_combo_valid=1;g_srd_live_combo_id=0;
    }
    slot->max_public=maxPublic;
    slot->max_private=maxPrivate;

    /* XSESSION_CREATE_HOST is bit 0 in GFWL.  For a non-host create,
       Shadowrun may provide the remote host's existing XSESSION_INFO.  Do not
       overwrite that identity as selector127 did. */
    if(!(flags&1UL) && info && xnkid_nonzero(&info->sessionID)){
        slot->info=*info;
        preserve_remote=1;
    }else{
        session_make_identity(slot,tag);
    }

    if(nonce){
        if(!(flags&1UL) && *nonce) slot->nonce=*nonce;
        else *nonce=slot->nonce;
    }
    if(info && !preserve_remote) *info=slot->info;
    if(outHandle) *outHandle=(HANDLE)slot;

    if(flags==5||(!(flags&1)&&preserve_remote))rules_guest_begin(flags,slot->info.sessionID.ab,(HANDLE)slot);
    trace_session_create_detail(flags,slot,preserve_remote);
    if(!preserve_remote)srd_register_session(slot,"create");

    if(overlapped){
        complete_xoverlapped(overlapped);
        trace_line("XSessionCreate_PENDING_COMPLETE");
        return 997;
    }

    trace_line("XSessionCreate_OK");
    return ERROR_SUCCESS;
}
/* selector199.1 dedicated-server bootstrap: implement the synchronous
   XStringVerify response layout used by GFWL.  STRING_VERIFY_RESPONSE is
   packed to one byte: WORD wNumStrings at +0, HRESULT* pStringResult at +2.
   The result array immediately follows the six-byte header.  Shadowrun
   dereferences pStringResult immediately after this call, so returning success
   without initializing the response (selector199.0) still crashed. */
EXPORT DWORD STDCALL XStringVerify(
    DWORD dwFlags,const void *szLocale,DWORD dwNumStrings,const void *pStringData,
    DWORD cbResults,void *pResults,void *pOverlapped)
{
    char z[16];
    BYTE *r=(BYTE*)pResults;
    DWORD need;
    trace_line("XStringVerify");
    append_text("O207 XSTRINGVERIFY flags=");u32hex(z,dwFlags);append_text(z);
    append_text(" locale=");u32hex(z,(DWORD)(ULONG_PTR)szLocale);append_text(z);
    append_text(" count=");u32hex(z,dwNumStrings);append_text(z);
    append_text(" strings=");u32hex(z,(DWORD)(ULONG_PTR)pStringData);append_text(z);
    append_text(" cb=");u32hex(z,cbResults);append_text(z);
    append_text(" results=");u32hex(z,(DWORD)(ULONG_PTR)pResults);append_text(z);
    append_text(" ov=");u32hex(z,(DWORD)(ULONG_PTR)pOverlapped);append_text(z);
    append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);

    if(!r)return ERROR_INVALID_PARAMETER;
    if(dwNumStrings > 0x3FFFFFFEUL)return 122UL;
    need=6UL+(dwNumStrings*4UL);
    if(cbResults<need)return 122UL;

    /* Packed STRING_VERIFY_RESPONSE. */
    r[0]=(BYTE)(dwNumStrings&0xFF);
    r[1]=(BYTE)((dwNumStrings>>8)&0xFF);
    wr32le(r+2,(DWORD)(ULONG_PTR)(r+6));
    for(DWORD i=0;i<dwNumStrings;i++)wr32le(r+6+(i*4UL),ERROR_SUCCESS);

    append_text("O207 XSTRINGVERIFY_OK header=");u32hex(z,6UL);append_text(z);
    append_text(" need=");u32hex(z,need);append_text(z);
    append_text(" resultptr=");u32hex(z,(DWORD)(ULONG_PTR)(r+6));append_line(z);
    return ERROR_SUCCESS;
}
EXPORT DWORD CDECL Stub_5305(void){char z[16];trace_line("Stub_5305");append_text("O134 Stub_5305 caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);return 0;}
EXPORT DWORD STDCALL XFriendsCreateEnumerator(
    DWORD userIndex,
    DWORD startingIndex,
    DWORD friendsToReturn,
    DWORD *bufferBytes,
    HANDLE *outEnum)
{
    trace_line("XFriendsCreateEnumerator");
    { char z[16]; append_text("O134 FRIENDENUM user=");u32hex(z,userIndex);append_text(z);append_text(" start=");u32hex(z,startingIndex);append_text(z);append_text(" count=");u32hex(z,friendsToReturn);append_text(z);append_text(" pcb=");u32hex(z,(DWORD)(ULONG_PTR)bufferBytes);append_text(z);append_text(" outEnum=");u32hex(z,(DWORD)(ULONG_PTR)outEnum);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);}
    (void)userIndex;
    (void)startingIndex;

    /* Shadowrun allocates exactly the byte count returned here before calling
       XEnumerate.  This compatibility layer currently exposes an empty
       friends list, so the buffer is only scratch storage and is never
       populated by XEnumerate. */
    if(bufferBytes){
        DWORD n=friendsToReturn ? friendsToReturn : 1;
        if(n>100) n=100;
        *bufferBytes=n*0x100UL;
    }

    if(outEnum){
        *outEnum=XWSACreateEvent();
        if(!*outEnum) return 8;
    }

    return ERROR_SUCCESS;
}
EXPORT DWORD CDECL Stub_5314(void){char z[16];trace_line("Stub_5314");append_text("O135 Stub_5314 caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);return 0;}
EXPORT DWORD CDECL Stub_5315(void){char z[16];trace_line("Stub_5315");append_text("O135 Stub_5315 caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);return 0;}
EXPORT DWORD CDECL Stub_5317(void){char z[16];trace_line("Stub_5317");append_text("O135 Stub_5317 caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);return 0;}

typedef struct {
    XSESSION_INFO_LITE info;
    DWORD open_public,open_private,filled_public,filled_private;
    DWORD property_count,context_count;
    void *properties,*contexts;
} XSESSION_SEARCHRESULT_LITE;
typedef struct { DWORD result_count; XSESSION_SEARCHRESULT_LITE *results; } XSESSION_SEARCHRESULT_HEADER_LITE;

static DWORD srd_compact_matches(void){
    DWORD w=0,tag=local_instance_tag();
    for(DWORD i=0;i<g_srd_match_count;i++){
        if(g_srd_matches[i].owner_tag==tag)continue;
        if(w!=i)g_srd_matches[w]=g_srd_matches[i];
        w++;
    }
    g_srd_match_count=w;return w;
}
static DWORD srd_fill_search_results(DWORD maxResults,DWORD *pcbResults,XSESSION_SEARCHRESULT_HEADER_LITE *hdr,void *overlapped,const XNKID *wanted){
    DWORD count=srd_query_directory();srd_compact_matches();count=g_srd_match_count;
    /* optional ID filter, compact in-place before applying maxResults */
    if(wanted){DWORD w=0;for(DWORD i=0;i<count;i++){int eq=1;for(int j=0;j<8;j++)if(g_srd_matches[i].info[j]!=wanted->ab[j]){eq=0;break;}if(eq){if(w!=i)g_srd_matches[w]=g_srd_matches[i];w++;}}count=w;g_srd_match_count=w;}
    if(maxResults&&count>maxResults)count=maxResults;
    DWORD need=sizeof(XSESSION_SEARCHRESULT_HEADER_LITE)+count*sizeof(XSESSION_SEARCHRESULT_LITE);
    if(!pcbResults)return ERROR_INVALID_PARAMETER;
    if(!hdr||*pcbResults<need){*pcbResults=need;{char z[16];append_text("O135 SEARCH size count=");u32hex(z,count);append_text(z);append_text(" bytes=");u32hex(z,need);append_line(z);}return 122;}
    mem_zero(hdr,*pcbResults);hdr->result_count=count;hdr->results=(XSESSION_SEARCHRESULT_LITE*)((BYTE*)hdr+sizeof(*hdr));
    for(DWORD i=0;i<count;i++){
        SRD_MATCH*m=&g_srd_matches[i];XSESSION_SEARCHRESULT_LITE*r=&hdr->results[i];memcpy(&r->info,m->info,60);
        r->open_public=m->max_public;r->open_private=m->max_private;r->filled_public=0;r->filled_private=0;r->property_count=0;r->context_count=0;r->properties=0;r->contexts=0;
        /* Authenticated dedicated rows already return the complete advertised
           XNADDR. Connect resolves the selected peer. Merely refreshing the
           browser must not occupy a live routing slot for every listed game. */
        if(!loc_is_dedicated(m) || !(m->flags&0x10000000UL)){
            DWORD vip=(m->real_ip && m->real_ip!=physical_loopback_ip())?remote_virtual_ip_for_endpoint(m->real_ip,m->real_port_net,&r->info.sessionID):virtual_ip_for_port_net(r->info.hostAddress.wPortOnline);
            peer_map_set(vip,r->info.hostAddress.wPortOnline,m->real_ip,m->real_port_net);
        }
    }
    *pcbResults=need;{char z[16];append_text("O135 SEARCH results=");u32hex(z,count);append_text(z);append_text(" bytes=");u32hex(z,need);append_line(z);}
    if(overlapped){complete_xoverlapped(overlapped);return 997;}return ERROR_SUCCESS;
}

EXPORT DWORD STDCALL XSessionSearchEx(DWORD procedureIndex,DWORD userIndex,DWORD numResults,DWORD numUsers,WORD numProperties,WORD numContexts,const void *searchProperties,const void *searchContexts,DWORD *pcbResults,XSESSION_SEARCHRESULT_HEADER_LITE *results,void *overlapped){
    char z[16];append_text("O135 XSessionSearchEx proc=");u32hex(z,procedureIndex);append_text(z);append_text(" max=");u32hex(z,numResults);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);
    (void)userIndex;(void)numUsers;(void)numProperties;(void)numContexts;(void)searchProperties;(void)searchContexts;return srd_fill_search_results(numResults,pcbResults,results,overlapped,0);
}
EXPORT DWORD STDCALL XSessionSearchByID(XNKID sessionID,DWORD userIndex,DWORD *pcbResults,XSESSION_SEARCHRESULT_HEADER_LITE *results,void *overlapped){
    char z[16];append_text("O135 XSessionSearchByID caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);(void)userIndex;return srd_fill_search_results(1,pcbResults,results,overlapped,&sessionID);
}
EXPORT DWORD STDCALL XSessionSearch(DWORD procedureIndex,DWORD userIndex,DWORD numResults,DWORD numUsers,DWORD numProperties,DWORD numContexts,const void *searchProperties,const void *searchContexts,DWORD *pcbResults,XSESSION_SEARCHRESULT_HEADER_LITE *results,void *overlapped){
    char z[16];append_text("O135 XSessionSearch proc=");u32hex(z,procedureIndex);append_text(z);append_text(" max=");u32hex(z,numResults);append_text(z);append_text(" props=");u32hex(z,numProperties);append_text(z);append_text(" ctx=");u32hex(z,numContexts);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);
    (void)userIndex;(void)numUsers;(void)searchProperties;(void)searchContexts;return srd_fill_search_results(numResults,pcbResults,results,overlapped,0);
}
EXPORT DWORD STDCALL XSessionModify(HANDLE h,DWORD flags,DWORD maxPublic,DWORD maxPrivate,void* overlapped){
    trace_line("XSessionModify");
    trace_session_handle_detail("XSessionModify_HANDLE",h);{SR_SESSION_SLOT*ss=session_from_handle(h);if(ss){ss->flags=flags;ss->max_public=maxPublic;ss->max_private=maxPrivate;srd_register_session(ss,"modify");}}
    if(g_remote_dedicated_active||g_dedicated_advert_active){char q[16];append_text("O211 SESSIONMOD_DEDI remoteDedi=");u32hex(q,(DWORD)g_remote_dedicated_active);append_text(q);append_text(" hostDedi=");u32hex(q,(DWORD)g_dedicated_advert_active);append_text(q);append_text(" flags=");u32hex(q,flags);append_text(q);append_text(" maxPub=");u32hex(q,maxPublic);append_line(q);}
    {char z[16];append_text("O135 SESSIONMOD flags=");u32hex(z,flags);append_text(z);append_text(" maxPub=");u32hex(z,maxPublic);append_text(z);append_text(" maxPriv=");u32hex(z,maxPrivate);append_text(z);append_text(" ov=");u32hex(z,(DWORD)(ULONG_PTR)overlapped);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);}
    if(overlapped){
        complete_xoverlapped(overlapped);
        trace_line("XSessionModify_PENDING_COMPLETE");
        return 997;
    }
    trace_line("XSessionModify_OK");
    return ERROR_SUCCESS;
}
EXPORT DWORD CDECL Stub_5323(void){char z[16];trace_line("Stub_5323");append_text("O134 Stub_5323 caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);return 0;}
EXPORT DWORD STDCALL XSessionLeaveLocal(
    HANDLE hSession,
    DWORD userCount,
    const DWORD *userIndexes,
    void *overlapped)
{
    trace_line("XSessionLeaveLocal");
    fov_session_reset("XSessionLeaveLocal");
    guide72_session_note("XSessionLeaveLocal");
    trace_session_handle_detail("XSessionLeaveLocal_HANDLE",hSession);
    (void)userCount;
    (void)userIndexes;

    if(overlapped){
        complete_xoverlapped(overlapped);
        return 997;
    }

    return ERROR_SUCCESS;
}
EXPORT DWORD STDCALL XSessionJoinRemote(
    HANDLE hSession,
    DWORD xuidCount,
    const XUID *xuids,
    const BOOL *privateSlots,
    void *overlapped)
{
    DWORD i,lim=xuidCount<8?xuidCount:8; char z[32];
    if(!host_admit_members(xuidCount,xuids))return 5; /* ERROR_ACCESS_DENIED; never complete as success. */
    trace_line("XSessionJoinRemote");
    {char q[16];append_text("O211 JOINREMOTE_REACHED remoteDedi=");u32hex(q,(DWORD)g_remote_dedicated_active);append_text(q);append_text(" hostDedi=");u32hex(q,(DWORD)g_dedicated_advert_active);append_line(q);}
    trace_session_handle_detail("XSessionJoinRemote_HANDLE",hSession);
    append_text("O179 JOINREMOTE count=");u32hex(z,xuidCount);append_line(z);
#if defined(SR_SELECTOR183) || defined(SR_SELECTOR184)
    if(xuidCount && xuids) {
        DWORD count_remote=1;
#ifdef SR_SELECTOR184
        if(g_remote_dedicated_active)count_remote=m184_dedi_remote_note((DWORD)xuids[0]);
#endif
        m183_arm_join((DWORD)xuids[0],count_remote);
        if(g_remote_dedicated_active&&!count_remote){
            char q[16];append_text("O217 DEDI_REMOTE_REPEAT xuid_lo=");u32hex(q,(DWORD)xuids[0]);append_text(q);append_text(" unique_count=");u32hex(q,g_m184_dedi_xuid_count);append_line(q);
        }
#ifdef SR_SELECTOR186
        if(count_remote&&g_m184_remote_join_count==2){
            g_m83_n=0; g_m83_hits=0;
            g_m84_n=0; g_m84_hits=0;
            append_line("O186 NONCE_PROBES_ARMED second remote join");
#ifdef SR_SELECTOR187
            sr187_force_known_client_peers_to_relay((g_remote_dedicated_active&&g_remote_dedicated_kid_valid)?g_remote_dedicated_kid.ab:0);
#endif
        }
#endif
    }
#endif
    for(i=0;i<lim;i++){
        XUID v=xuids?xuids[i]:0;
        append_text("O179 JOINREMOTE_XUID idx=");u32hex(z,i);append_text(z);append_text(" lo=");u32hex(z,(DWORD)v);append_text(z);append_text(" hi=");u32hex(z,(DWORD)(v>>32));append_text(z);
        if(privateSlots){append_text(" private=");u32hex(z,(DWORD)privateSlots[i]);append_text(z);}
        append_line("");
    }
    (void)privateSlots;

    if(overlapped){
        complete_xoverlapped(overlapped);
        return 997;
    }
    return ERROR_SUCCESS;
}
EXPORT DWORD STDCALL XSessionJoinLocal(
    HANDLE hSession,
    DWORD userCount,
    const DWORD *userIndexes,
    const BOOL *privateSlots,
    void *overlapped)
{
    trace_line("XSessionJoinLocal");
    trace_session_handle_detail("XSessionJoinLocal_HANDLE",hSession);
    (void)userIndexes;
    (void)privateSlots;

    /* Shadowrun's local-session path joins one local user here.  For this
       diagnostic backend there is no remote service to update; accepting
       the member locally is sufficient. */
    if(userCount == 0){
        trace_line("XSessionJoinLocal_EMPTY");
    }

    if(overlapped){
        complete_xoverlapped(overlapped);
        trace_line("XSessionJoinLocal_PENDING_COMPLETE");
        return 997; /* ERROR_IO_PENDING - required by Shadowrun callsite */
    }

    trace_line("XSessionJoinLocal_OK");
    return ERROR_SUCCESS;
}

#include "profile_pa1.inc"
EXPORT DWORD STDCALL XUserReadProfileSettings(DWORD title,DWORD user,DWORD count,const DWORD*ids,DWORD*size,void*results,void*overlapped){
 return pa1_read(title,user,count,ids,size,results,overlapped);
}
EXPORT DWORD STDCALL XOnlineGetServiceInfo(DWORD serviceId,void* serviceInfo){
    {char z[16];trace_line("XOnlineGetServiceInfo");append_text("O134 SERVICEINFO service=");u32hex(z,serviceId);append_text(z);append_text(" out=");u32hex(z,(DWORD)(ULONG_PTR)serviceInfo);append_text(z);append_text(" caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);}
    (void)serviceId;(void)serviceInfo;
    trace_line("XOnlineGetServiceInfo_OK");
    /* Match the known compatibility implementation during boot. */
    return 0x4DBUL;
}
EXPORT DWORD CDECL Stub_5335(void){char z[16];trace_line("Stub_5335");append_text("O134 Stub_5335 caller=");u32hex(z,(DWORD)(ULONG_PTR)__builtin_return_address(0));append_line(z);return 0;}
EXPORT DWORD STDCALL XSessionLeaveRemote(
    HANDLE hSession,
    DWORD xuidCount,
    const XUID *xuids,
    void *overlapped)
{
    DWORD i,lim=xuidCount<8?xuidCount:8; char z[32];
    host_forget_members(xuidCount,xuids);
    trace_line("XSessionLeaveRemote");
    trace_session_handle_detail("XSessionLeaveRemote_HANDLE",hSession);
    append_text("O179 LEAVEREMOTE count=");u32hex(z,xuidCount);append_line(z);
    for(i=0;i<lim;i++){
        XUID v=xuids?xuids[i]:0;
        append_text("O179 LEAVEREMOTE_XUID idx=");u32hex(z,i);append_text(z);append_text(" lo=");u32hex(z,(DWORD)v);append_text(z);append_text(" hi=");u32hex(z,(DWORD)(v>>32));append_line(z);
    }

    if(overlapped){
        complete_xoverlapped(overlapped);
        return 997;
    }
    return ERROR_SUCCESS;
}
EXPORT DWORD STDCALL XUserWriteProfileSettings(DWORD user,DWORD count,const void*settings,void*overlapped){
 return pa1_store(user,count,settings,overlapped);
}
EXPORT DWORD STDCALL XStorageBuildServerPath(DWORD a1,DWORD a2,DWORD a3,DWORD a4,DWORD a5,DWORD a6,DWORD a7){
    trace_line("XStorageBuildServerPath");
    (void)a1;(void)a2;(void)a3;(void)a4;(void)a5;(void)a6;(void)a7;
    trace_line("XStorageBuildServerPath_OK");
    return 0;
}
EXPORT DWORD STDCALL XStorageDownloadToMemory(DWORD a1,const unsigned short*a2,DWORD a3,DWORD a4,DWORD a5,DWORD a6,DWORD a7){
    trace_line("XStorageDownloadToMemory");
    (void)a1;(void)a2;(void)a3;(void)a4;(void)a5;(void)a6;(void)a7;
    trace_line("XStorageDownloadToMemory_OK");
    return 0;
}

#include "host1_net.inc"
#include "private_rules.inc"
#include "chat_net.inc"
#include "route_report21.inc"
#include "matchinfo_server.inc"
#include "host_metrics1.inc"
#include "network_report1.inc"
#include "hd2.inc"
