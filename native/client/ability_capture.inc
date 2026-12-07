/* Opt-in private diagnostics. Event hooks read the order and write only to a
 * bounded local ring. Files are written once the player marks an incident. */
#include "ability_models.inc"
#define ABILITY_CAP 512
typedef struct { DWORD tick,gap,stage,asset,order,value; } ABILITY_ROW;
static ABILITY_ROW ability_ring[ABILITY_CAP],ability_copy[ABILITY_CAP];
static DWORD ability_total,ability_lock,ability_lost,ability_clock,ability_gap;
static DWORD ability_key,ability_pending,ability_last_tick,ability_have_tick,ability_phase;
static DWORD ability_enabled,ability_io_lock;
static DWORD ability_back_queue,ability_back_withdraw,ability_back_object,ability_back_callback;
static WORD ability_path[320];
static const char *const ability_stages[]={"","queued","withdraw_requested","factory_result","callback_return"};
/* Called with live FP/SIMD registers and the direction flag cleared by the
 * stubs. Keep this leaf integer-only, including its fast rejection path. */
__declspec(noinline) __attribute__((target("no-sse,no-sse2,no-mmx")))
static void CDECL ability_record(DWORD stage,const DWORD *order,DWORD value){
    DWORD tag,i;
    ABILITY_ROW *row;
    if(!ability_enabled)return;
    tag=ability_model(order[2],order[3]);
    if(!tag)return;
    if(__atomic_exchange_n(&ability_lock,1,__ATOMIC_ACQUIRE)){
        __atomic_fetch_add(&ability_lost,1,__ATOMIC_RELAXED);return;
    }
    i=ability_total++;
    row=&ability_ring[i&(ABILITY_CAP-1)];
    row->tick=ability_clock;row->gap=ability_gap;row->stage=stage;row->asset=tag;
    row->order=(DWORD)(ULONG_PTR)order;row->value=value;
    __atomic_store_n(&ability_lock,0,__ATOMIC_RELEASE);
}
__declspec(naked) static void ability_queue(void){__asm{
    pushfd
    pushad
    cld
    mov eax,[esp+36]
    push 0
    push eax
    push 1
    call ability_record
    add esp,12
    popad
    popfd
    mov eax,[edx+30h]
    push dword ptr [ability_back_queue]
    jmp eax
}}
__declspec(naked) static void ability_withdraw(void){__asm{
    pushfd
    pushad
    cld
    push 0
    push esi
    push 2
    call ability_record
    add esp,12
    popad
    popfd
    mov eax,[ecx]
    mov edx,[eax+2ch]
    jmp dword ptr [ability_back_withdraw]
}}
__declspec(naked) static void ability_object(void){__asm{
    pushfd
    pushad
    cld
    push edi
    push esi
    push 3
    call ability_record
    add esp,12
    popad
    popfd
    mov eax,[esi+1ch]
    test eax,eax
    jmp dword ptr [ability_back_object]
}}
__declspec(naked) static void ability_callback(void){__asm{
    pushfd
    pushad
    cld
    movzx ecx,al
    push ecx
    push esi
    push 4
    call ability_record
    add esp,12
    popad
    popfd
    add esp,12
    mov bl,al
    jmp dword ptr [ability_back_callback]
}}
static const DWORD ability_sites[]={0x7c85ca,0x7c8599,0x0ec366,0x0ec375};
static const BYTE ability_original[][5]={{0x8b,0x42,0x30,0xff,0xd0},{0x8b,0x01,0x8b,0x50,0x2c},
                                        {0x8b,0x46,0x1c,0x85,0xc0},{0x83,0xc4,0x0c,0x8a,0xd8}};
__declspec(noinline) static void ability_install_hooks(void){
    DWORD b=g_kbm1_base,old[4]={0},touched[4]={0},i,j,site;
    const void *targets[]={ability_queue,ability_withdraw,ability_object,ability_callback};
    DWORD *resume[]={&ability_back_queue,&ability_back_withdraw,&ability_back_object,&ability_back_callback};
    BYTE jump[5]={0xe9};
    if(!b||!pVirtualProtect||!g_guide72_flush||ability_enabled)return;
    /* Match the enclosing callback call and its two result tests as well. */
    if(!guide72_signature(b+0x0ec370,(const BYTE*)"\x51\x57\x56\xff\xd0",5)||
       !guide72_signature(b+0x0ec37a,(const BYTE*)"\x85\xff\x74\x48\x84\xdb",6))return;
    for(i=0;i<4;i++){
        site=b+ability_sites[i];
        if(!guide72_signature(site,ability_original[i],5))return;
        *resume[i]=site+5;
    }
    for(i=0;i<4;i++){
        site=b+ability_sites[i];
        *(DWORD*)(jump+1)=(DWORD)(ULONG_PTR)targets[i]-(site+5);
        if(!pbw1_write(site,jump,&old[i],&touched[i])){
            for(j=i+1;j>0;j--)if(touched[j-1])pbw1_restore(b+ability_sites[j-1],ability_original[j-1],old[j-1]);
            return;
        }
    }
    ability_enabled=1;
}
static char *ability_field(char *p,DWORD v,int hex){
    char buf[16];*p++='\t';if(hex)u32hex(buf,v);else u32dec(buf,v);return m109_cat(p,buf);
}
static char ability_text[ABILITY_CAP*150+400];
__declspec(noinline) static DWORD CDECL ability_snapshot(DWORD now){
    DWORD n,start,i,lost,wrote=0,bytes; char *p=ability_text; HANDLE file;
    WORD path[340]; char stamp[16]; const char suffix[]="-Marked.tsv"; DWORD pos=0;
    if(!ability_path[0]||__atomic_exchange_n(&ability_lock,1,__ATOMIC_ACQUIRE))return 0;
    n=ability_total<ABILITY_CAP?ability_total:ABILITY_CAP;
    start=ability_total-n;lost=__atomic_load_n(&ability_lost,__ATOMIC_RELAXED);
    for(i=0;i<n;i++)ability_copy[i]=ability_ring[(start+i)&(ABILITY_CAP-1)];
    __atomic_store_n(&ability_lock,0,__ATOMIC_RELEASE);
    p=m109_cat(p,"Shadowrun ability capture v1\r\nhooks_active");p=ability_field(p,ability_enabled,0);
    p=m109_cat(p,"\r\nmarked_ms");p=ability_field(p,now,0);
    p=m109_cat(p,"\r\nolder_rows_overwritten");p=ability_field(p,start,0);
    p=m109_cat(p,"\r\nbusy_rows_missed");p=ability_field(p,lost,0);
    p=m109_cat(p,"\r\nsequence\tlast_game_poll_ms\tpoll_gap_ms\tstage\tmodel\torder\tvalue\r\n");
    for(i=0;i<n;i++){
        const ABILITY_ROW *r=&ability_copy[i];char num[16];
        u32dec(num,start+i+1);p=m109_cat(p,num);
        p=ability_field(p,r->tick,0);p=ability_field(p,r->gap,0);
        *p++='\t';p=m109_cat(p,ability_stages[r->stage]);*p++='\t';p=m109_cat(p,ability_labels[r->asset]);
        p=ability_field(p,r->order,1);p=ability_field(p,r->value,1);*p++='\r';*p++='\n';
    }
    while(ability_path[pos]){path[pos]=ability_path[pos];pos++;}
    u32dec(stamp,now);for(i=0;stamp[i];i++)path[pos++]=stamp[i];
    for(i=0;suffix[i];i++)path[pos++]=suffix[i];path[pos]=0;
    file=pCreateFileW(path,0x40000000,1,0,2,0x80,0);
    if(file==(HANDLE)(ULONG_PTR)-1)return 2;
    bytes=(DWORD)(p-ability_text);
    BOOL ok=pWriteFile(file,ability_text,bytes,&wrote,0);
    pCloseHandle(file);
    return (ok&&wrote==bytes)?1:2;
}
static void ability_tick(void){
    DWORD now,down;
    if(!ability_phase||__atomic_exchange_n(&ability_io_lock,1,__ATOMIC_ACQUIRE))return;
    now=pGetTickCount();
    if(ability_have_tick&&now==ability_last_tick)goto done;
    ability_gap=ability_have_tick?now-ability_last_tick:0;ability_clock=now;
    ability_last_tick=now;ability_have_tick=1;
    down=(pGetAsyncKeyState(0x11)&0x8000)&&(pGetAsyncKeyState(0x10)&0x8000)&&(pGetAsyncKeyState(0x77)&0x8000);
    if(down&&!ability_key)ability_pending=1;
    ability_key=down;
    if(ability_pending&&ability_snapshot(now))ability_pending=0;
done:
    __atomic_store_n(&ability_io_lock,0,__ATOMIC_RELEASE);
}
typedef DWORD (STDCALL *ABILITY_TEMP)(DWORD,WORD*);
static int ability_path_init(ABILITY_TEMP temp,DWORD pid){
    const char prefix[]="Shadowrun-Ability-";
    char num[16];DWORD i,n=temp(260,ability_path);
    if(!n||n>=260){ability_path[0]=0;return 0;}
    if(ability_path[n-1]!='\\'&&ability_path[n-1]!='/')ability_path[n++]='\\';
    for(i=0;prefix[i];i++)ability_path[n++]=prefix[i];
    u32dec(num,pid);for(i=0;num[i];i++)ability_path[n++]=num[i];
    ability_path[n++]='-';
    ability_path[n]=0;return 1;
}
static void ability_install(void){
    HMODULE kernel,user;ABILITY_TEMP temp;
    if(ability_phase||!pGetProcAddress||!pGetCurrentProcessId||!pGetTickCount||!pCreateFileW||!pWriteFile||!pCloseHandle)return;
    kernel=find_module("kernel32.dll");user=find_module("user32.dll");
    if(!kernel||!user)return;
    temp=(ABILITY_TEMP)pGetProcAddress(kernel,"GetTempPathW");
    if(!pGetAsyncKeyState)pGetAsyncKeyState=(PFN_GetAsyncKeyState)pGetProcAddress(user,"GetAsyncKeyState");
    if(!temp||!pGetAsyncKeyState||!ability_path_init(temp,pGetCurrentProcessId()))return;
    ability_install_hooks();ability_phase=1;
}
