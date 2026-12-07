/* Enumerate the game directory containing the executable and the current
 * user's temporary marked captures. Never recurse or follow reparse points. */
typedef struct {DWORD attr,times[6],size[2],reserved[2];WORD name[260],shortname[14];} TRACE_FIND;
typedef DWORD (STDCALL *TRACE_EXE)(void*,WORD*,DWORD);
typedef DWORD (STDCALL *TRACE_TEMP)(DWORD,WORD*);
typedef HANDLE (STDCALL *TRACE_FIRST)(const WORD*,TRACE_FIND*);
typedef int (STDCALL *TRACE_NEXT)(HANDLE,TRACE_FIND*);
typedef int (STDCALL *TRACE_CLOSE)(HANDLE);
typedef int (STDCALL *TRACE_DELETE)(const WORD*);
static int trace_ascii(WORD c){return c>='A'&&c<='Z'?c+32:c;}
static int trace_take(const WORD **s,const char *prefix){
    const WORD *p=*s;while(*prefix){if(trace_ascii(*p++)!=*prefix++)return 0;}*s=p;return 1;
}
static int trace_digits(const WORD **s,int hex,int min,int max){
    const WORD *p=*s;int n=0;for(;n<max;n++,p++){int c=trace_ascii(*p);if(!((c>='0'&&c<='9')||(hex&&c>='a'&&c<='f')))break;}
    if(n<min)return 0;*s=p;return 1;
}
static int trace_old_name(const WORD *name,int temp){
    const WORD *s=name;
    if(temp)return trace_take(&s,"shadowrun-ability-")&&trace_digits(&s,0,1,10)&&trace_take(&s,"-")&&trace_digits(&s,0,1,10)&&trace_take(&s,"-marked.tsv")&&!*s;
    if(trace_take(&s,"shadowrun_xlive_lan_trace_")||trace_take(&s,"shadowrun_gfwl_flight_caller_"))
        return trace_digits(&s,1,8,8)&&trace_take(&s,".txt")&&!*s;
    if(trace_take(&s,"shadowrun_at1_")||trace_take(&s,"shadowrun_at2_"))
        return trace_digits(&s,0,1,10)&&trace_take(&s,"_")&&trace_digits(&s,0,1,10)&&trace_take(&s,".bin")&&!*s;
    return 0;
}
static void trace_clean_dir(WORD *path,DWORD prefix,int temp,TRACE_FIRST first,TRACE_NEXT next,TRACE_CLOSE close,TRACE_DELETE erase){
    TRACE_FIND entry;HANDLE h;DWORD n;
    if(!prefix||prefix>=259)return;
    path[prefix]='*';path[prefix+1]=0;h=first(path,&entry);
    if(h==(HANDLE)(ULONG_PTR)-1)return;
    do{
        if(entry.attr&(0x10UL|0x400UL)||!trace_old_name(entry.name,temp))continue;
        for(n=0;n+prefix<259&&entry.name[n];n++)path[prefix+n]=entry.name[n];
        if(entry.name[n])continue;
        path[prefix+n]=0;erase(path);
    }while(next(h,&entry));close(h);
}
static void cleanup_player_traces(void){
    static DWORD once;WORD path[260];DWORD len;void*k=find_module("kernel32.dll");
    if(!k||!pGetProcAddress||__sync_lock_test_and_set(&once,1))return;
    TRACE_EXE exe=(TRACE_EXE)pGetProcAddress(k,"GetModuleFileNameW");TRACE_TEMP temp=(TRACE_TEMP)pGetProcAddress(k,"GetTempPathW");
    TRACE_FIRST first=(TRACE_FIRST)pGetProcAddress(k,"FindFirstFileW");TRACE_NEXT next=(TRACE_NEXT)pGetProcAddress(k,"FindNextFileW");
    TRACE_CLOSE close=(TRACE_CLOSE)pGetProcAddress(k,"FindClose");TRACE_DELETE erase=(TRACE_DELETE)pGetProcAddress(k,"DeleteFileW");
    if(!first||!next||!close||!erase)return;
    if(exe&&(len=exe(0,path,260))&&len<260){while(len&&path[len-1]!='\\'&&path[len-1]!='/')len--;trace_clean_dir(path,len,0,first,next,close,erase);}
    if(temp&&(len=temp(260,path))&&len<259&&(path[len-1]=='\\'||path[len-1]=='/'))trace_clean_dir(path,len,1,first,next,close,erase);
}
