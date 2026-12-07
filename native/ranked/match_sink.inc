/* Dedicated worker output. The date and start tick separate process restarts
 * and rotate long-running public servers at midnight UTC. */
typedef void (STDCALL *MATCH_UTC)(WORD*);
static MATCH_UTC match_utc;
static int match_prefix(const char*s,const char*p){while(*p)if(*s++!=*p++)return 0;return 1;}
static char* match_decimal(char*out,WORD n,DWORD width){
    for(DWORD i=width;i;i--){out[i-1]='0'+n%10;n/=10;}return out+width;
}
static void match_write(const char*line,DWORD length){
    static HANDLE file;static DWORD day,started,lock;
    static DWORD retry;
    if(!match_prefix(line,"SPELLCAST ")&&!match_prefix(line,"TREECAST ")&&!match_prefix(line,"TOL2 SEED ")&&
       !match_prefix(line,"MATCHSTAT ")&&!match_prefix(line,"DSP1 METADATA "))return;
    if(!pGetCurrentProcessId||!pCreateFileA||!pWriteFile||!pGetTickCount||!pGetProcAddress)return;
    if(__sync_lock_test_and_set(&lock,1))return;
    if(!match_utc)match_utc=(MATCH_UTC)pGetProcAddress(find_module("kernel32.dll"),"GetSystemTime");
    if(match_utc){
        WORD date[8];match_utc(date);DWORD today=(date[0]<<9)|(date[1]<<5)|date[3],now=pGetTickCount();
        if(day!=today||(file==0&&(LONG)(now-retry)>=0)){
            if(!started)started=now?now:1;
            char name[86],*p=m109_cat(name,"Shadowrun-match-");
            p=match_decimal(p,date[0],4);p=match_decimal(p,date[1],2);p=match_decimal(p,date[3],2);
            *p++='-';p=m109_hex(p,pGetCurrentProcessId());*p++='-';p=m109_hex(p,started);*m109_cat(p,".log")=0;
            if(file)pCloseHandle(file);
            file=pCreateFileA(name,4,3,0,4,0x80,0);if((LONG)(ULONG_PTR)file==-1)file=0;
            day=today;retry=now+10000;
        }
        if(file&&length<=900){
            char out[940],*p=match_decimal(out,date[4],2);*p++=':';p=match_decimal(p,date[5],2);*p++=':';p=match_decimal(p,date[6],2);*p++='.';p=match_decimal(p,date[7],3);
            *p++='Z';*p++=' ';memcpy(p,line,length);DWORD n=0;
            if(!pWriteFile(file,out,(DWORD)(p-out)+length,&n,0)){pCloseHandle(file);file=0;retry=now+10000;}
        }
    }
    __sync_lock_release(&lock);
}
