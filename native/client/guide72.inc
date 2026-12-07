/* GUIDE72 / 199.17.17: native Show + Enabled suppression.
 * Reverse engineered from the supplied retail Shadowrun.exe, not SDK guesses.
 *
 * 2820C: lookup([ESI+4], L"PCGuideButton", ESI+8).
 * 28230: all lookup/fallback paths converge with the current handle in ESI+8.
 * 77B7B4: native Show(handle, bool), confirmed via the "Show" property callback.
 * 78939D: native Enabled(handle, bool), confirmed via "Enabled" callback.
 * 77ADF4: XUI message send; Show=0x12, Enabled=0x7D3, bool at *msg.payload.
 *
 * Hook the common binding point, disable immediately, and coerce subsequent
 * Show/Enabled requests for registered GUIDE handles only. The whole 32-bit
 * handle (index + generation) is retained; no UI object pointer is cached.
 * No alpha writes, debug-register watches, or guessed dispatcher fields.
 */
#define GUIDE72_BIND_RVA 0x00028230UL
#define GUIDE72_SEND_RVA 0x0077ADF4UL
#define GUIDE72_SHOW_RVA 0x0077B7B4UL
#define GUIDE72_ENABLE_RVA 0x0078939DUL
#define GUIDE72_NAME_RVA 0x00B0DBECUL
#define GUIDE72_SHOW_MESSAGE 0x12UL
#define GUIDE72_ENABLE_MESSAGE 0x7D3UL

static char *m109_cat(char *,const char *);
static char *m109_hex(char *,DWORD);
static void m109_atomic_line(const char *);
typedef DWORD (STDCALL *GUIDE72_SET_FN)(DWORD,DWORD);
typedef BOOL (STDCALL *GUIDE72_FLUSH_FN)(HANDLE,const void*,DWORD);
static GUIDE72_FLUSH_FN g_guide72_flush;
static GUIDE72_SET_FN g_guide72_show,g_guide72_enable;
static DWORD g_guide72_bind_cont,g_guide72_send_cont,g_guide72_installed;
/* O(1), full-generation match; 256 KiB zero-initialized BSS. */
static volatile DWORD g_guide72_handles[65536];
static DWORD g_guide72_bind_count,g_guide72_filter_count,g_guide72_press_count;
/* HOST39: one-shot request used by Host Options to reuse Shadowrun's own
   edit-message constructor for a native XUI SET_CARET_POSITION dispatch. */
static volatile DWORD g_host39_caret_armed,g_host39_caret_handle,g_host39_caret_pos;
static DWORD g_host39_caret_count;

static int guide72_range(DWORD addr,DWORD bytes,int write){
    MEMORY_BASIC_INFORMATION_LITE m;DWORD lo,offset,pr;
    if(!addr||!bytes||!pVirtualQuery)return 0;
    if(!pVirtualQuery((void*)(ULONG_PTR)addr,&m,sizeof(m))||m.State!=0x1000UL)return 0;
    if(m.Protect&0x100UL)return 0;
    pr=m.Protect&0xffUL;
    if(write){if(pr!=0x04UL&&pr!=0x08UL&&pr!=0x40UL&&pr!=0x80UL)return 0;}
    else if(!mh20_readable_protect(m.Protect))return 0;
    lo=(DWORD)(ULONG_PTR)m.BaseAddress;
    if(addr<lo)return 0;
    offset=addr-lo;
    return offset<m.RegionSize && bytes<=m.RegionSize-offset;
}
static int guide72_is_guide(DWORD h){
    return h&&h!=0xffffffffUL&&g_guide72_handles[h&0xffffUL]==h;
}
static void CDECL guide72_bound(DWORD owner){
    DWORD h,show_result,enable_result;char line[256],*p=line;
    if(!g_guide72_installed||!guide72_range(owner,12,0))return;
    h=*(DWORD*)(ULONG_PTR)(owner+8);
    if(!h||h==0xffffffffUL)return;
    g_guide72_handles[h&0xffffUL]=h;
    /* Executed on the native UI binding thread, before the menu can render. */
    enable_result=g_guide72_enable(h,0);
    show_result=g_guide72_show(h,0);
    ++g_guide72_bind_count;
    if(g_guide72_bind_count<=128){
        p=m109_cat(p,"GUIDE72 BIND owner=");p=m109_hex(p,owner);
        p=m109_cat(p," handle=");p=m109_hex(p,h);
        p=m109_cat(p," show_hr=");p=m109_hex(p,show_result);
        p=m109_cat(p," enabled_hr=");p=m109_hex(p,enable_result);
        p=m109_cat(p," count=");p=m109_hex(p,g_guide72_bind_count);*p=0;
        m109_atomic_line(line);
    }
}
/* Optional Controls-only visibility policy, installed after signature checks. */
static void (*g_k28_visibility_filter)(DWORD,DWORD);
static void (*g_br1_visibility_filter)(DWORD,DWORD);
static int rules_input_event(DWORD,DWORD*);
static int CDECL guide72_filter(DWORD h,DWORD evt){
    DWORD msg,payload,oldv,oldsize;char line[224],*p=line;
    if(!guide72_range(evt,20,0))return 0;
    msg=*(DWORD*)(ULONG_PTR)(evt+4);
    if(rules_input_event(h,(DWORD*)(ULONG_PTR)evt)) { *(DWORD*)(ULONG_PTR)(evt+8)=1;return 1; }
    if(g_br1_visibility_filter)g_br1_visibility_filter(h,evt);
    if(g_k28_visibility_filter&&msg==GUIDE72_SHOW_MESSAGE)g_k28_visibility_filter(h,evt);
    /* HOST39: host_edit_set_native constructs a fully native XUI edit message.
       For an armed password handle, convert that one SET_TEXT send (0x7E0)
       into SET_CARET_POSITION (2027 / 0x7EB) before the dispatcher sees it.
       This preserves XUI's native typing path and avoids guessing object state. */
    if(g_host39_caret_armed&&h==g_host39_caret_handle&&msg==0x000007e0UL){
        payload=*(DWORD*)(ULONG_PTR)(evt+16);oldsize=*(DWORD*)(ULONG_PTR)(evt+12);
        if(guide72_range(payload,4,1)){
            *(DWORD*)(ULONG_PTR)(evt+4)=0x000007ebUL;
            *(DWORD*)(ULONG_PTR)(evt+12)=4;
            *(DWORD*)(ULONG_PTR)payload=g_host39_caret_pos;
            g_host39_caret_armed=0;
            if(++g_host39_caret_count<=64){
                p=m109_cat(p,"HOST39 CARET_SET handle=");p=m109_hex(p,h);
                p=m109_cat(p," pos=");p=m109_hex(p,g_host39_caret_pos);
                p=m109_cat(p," oldmsg=");p=m109_hex(p,msg);
                p=m109_cat(p," oldsize=");p=m109_hex(p,oldsize);*p=0;
                m109_atomic_line(line);
            }
            return 0;
        }
    }
    if(!guide72_is_guide(h))return 0;
    if(msg!=GUIDE72_SHOW_MESSAGE&&msg!=GUIDE72_ENABLE_MESSAGE)return 0;
    if(*(DWORD*)(ULONG_PTR)(evt+12)!=4)return 0;
    payload=*(DWORD*)(ULONG_PTR)(evt+16);
    if(!guide72_range(payload,4,1))return 0;
    oldv=*(DWORD*)(ULONG_PTR)payload;
    if(!oldv)return 0;
    *(DWORD*)(ULONG_PTR)payload=0;
    ++g_guide72_filter_count;
    if(g_guide72_filter_count<=32){
        p=m109_cat(p,"GUIDE72 FORCE_FALSE handle=");p=m109_hex(p,h);
        p=m109_cat(p," message=");p=m109_hex(p,msg);
        p=m109_cat(p," requested=");p=m109_hex(p,oldv);*p=0;
        m109_atomic_line(line);
    }
    return 0;
}
static void guide72_session_note(const char *reason){
    char line[192],*p=line;
    p=m109_cat(p,"GUIDE72 SESSION reason=");p=m109_cat(p,reason);
    p=m109_cat(p," bind_count=");p=m109_hex(p,g_guide72_bind_count);*p=0;
    m109_atomic_line(line);
    /* Session changes are not UI destruction. New generation handles are
       registered by the next actual UI bind, without clearing live screens. */
}
static void CDECL guide72_unexpected_press(DWORD owner,DWORD user,DWORD caller){
    DWORD base=ct_title_base(),h=0;char line[256],*p=line;
    if(++g_guide72_press_count>32)return;
    if(caller==base+0x28716UL&&guide72_range(owner,12,0))h=*(DWORD*)(ULONG_PTR)(owner+8);
    p=m109_cat(p,"GUIDE72 OVERLAY_BLOCK user=");p=m109_hex(p,user);
    p=m109_cat(p," caller_rva=");p=m109_hex(p,caller>=base?caller-base:caller);
    p=m109_cat(p," handle=");p=m109_hex(p,h);
    p=m109_cat(p," registered=");p=m109_hex(p,guide72_is_guide(h));*p=0;
    m109_atomic_line(line);
}

/* Save flags, GPRs, x87, and SSE state around C/native calls. EBX retains the
   original saved stack and is preserved by the cdecl helper. */
__declspec(naked) static void guide72_bind_wrap(void){__asm{
    pushfd
    pushad
    mov ebx,esp
    sub esp,528
    and esp,-16
    fxsave [esp]
    cld
    push esi
    call guide72_bound
    add esp,4
    fxrstor [esp]
    mov esp,ebx
    popad
    popfd
    cmp dword ptr [esi+0x0c],0
    lea edi,[esi+0x0c]
    jmp dword ptr [g_guide72_bind_cont]
}}
__declspec(naked) static void guide72_send_wrap(void){__asm{
    pushfd
    pushad
    mov ebx,esp
    sub esp,528
    and esp,-16
    fxsave [esp]
    cld
    push dword ptr [ebx+44]
    push dword ptr [ebx+40]
    call guide72_filter
    add esp,8
    test eax,eax
    jz forward_event
    fxrstor [esp]
    mov esp,ebx
    popad
    popfd
    mov eax,0
    ret 8
forward_event:
    fxrstor [esp]
    mov esp,ebx
    popad
    popfd
    push edi
    mov edi,dword ptr [esp+0x0c]
    jmp dword ptr [g_guide72_send_cont]
}}
static int guide72_signature(DWORD addr,const BYTE *sig,DWORD n){
    DWORD i;if(!guide72_range(addr,n,0))return 0;
    for(i=0;i<n;++i)if(((BYTE*)(ULONG_PTR)addr)[i]!=sig[i])return 0;
    return 1;
}
static int guide72_patch(DWORD addr,const BYTE *bytes,DWORD n){
    DWORD old=0,tmp=0,i;
    if(!pVirtualProtect((void*)(ULONG_PTR)addr,n,0x40,&old))return 0;
    for(i=0;i<n;++i)((BYTE*)(ULONG_PTR)addr)[i]=bytes[i];
    g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffffUL,(void*)(ULONG_PTR)addr,n);
    pVirtualProtect((void*)(ULONG_PTR)addr,n,old,&tmp);
    return 1;
}
static void guide72_install(void){
    DWORD base=ct_title_base(),i;HMODULE k;BYTE bind_patch[7],send_patch[5];
    static const BYTE bind_sig[7]={0x83,0x7e,0x0c,0x00,0x8d,0x7e,0x0c};
    static const BYTE send_sig[5]={0x57,0x8b,0x7c,0x24,0x0c};
    static const BYTE set_sig[7]={0x55,0x8b,0xec,0x83,0xec,0x14,0x53};
    static const unsigned short name[]={ 'P','C','G','u','i','d','e','B','u','t','t','o','n',0 };
    if(g_guide72_installed||!base)return;
    if(!pVirtualProtect&&!init_kernel())return;
    k=find_module("kernel32.dll");
    g_guide72_flush=k&&pGetProcAddress?(GUIDE72_FLUSH_FN)pGetProcAddress(k,"FlushInstructionCache"):0;
    if(!g_guide72_flush){append_line("GUIDE72 INSTALL_FAILED cache API unavailable");return;}
    if(!guide72_signature(base+GUIDE72_BIND_RVA,bind_sig,7)||
       !guide72_signature(base+GUIDE72_SEND_RVA,send_sig,5)||
       !guide72_signature(base+GUIDE72_SHOW_RVA,set_sig,7)||
       !guide72_signature(base+GUIDE72_ENABLE_RVA,set_sig,7)||
       !guide72_signature(base+GUIDE72_NAME_RVA,(const BYTE*)name,sizeof(name))||
       !guide72_range(base+0x28206UL,5,0)||
       *(BYTE*)(ULONG_PTR)(base+0x28206UL)!=0x68||
       *(DWORD*)(ULONG_PTR)(base+0x28207UL)!=base+GUIDE72_NAME_RVA){
        append_line("GUIDE72 INSTALL_FAILED retail signature mismatch");return;
    }
    g_guide72_show=(GUIDE72_SET_FN)(ULONG_PTR)(base+GUIDE72_SHOW_RVA);
    g_guide72_enable=(GUIDE72_SET_FN)(ULONG_PTR)(base+GUIDE72_ENABLE_RVA);
    g_guide72_bind_cont=base+GUIDE72_BIND_RVA+7;
    g_guide72_send_cont=base+GUIDE72_SEND_RVA+5;
    for(i=0;i<7;++i)bind_patch[i]=0x90;
    bind_patch[0]=0xe9;*(DWORD*)(bind_patch+1)=(DWORD)(ULONG_PTR)guide72_bind_wrap-(base+GUIDE72_BIND_RVA+5);
    send_patch[0]=0xe9;*(DWORD*)(send_patch+1)=(DWORD)(ULONG_PTR)guide72_send_wrap-(base+GUIDE72_SEND_RVA+5);
    if(!guide72_patch(base+GUIDE72_SEND_RVA,send_patch,5)){
        append_line("GUIDE72 INSTALL_FAILED message hook");return;
    }
    g_guide72_installed=1;
    if(!guide72_patch(base+GUIDE72_BIND_RVA,bind_patch,7)){
        g_guide72_installed=0;
        if(!guide72_patch(base+GUIDE72_SEND_RVA,send_sig,5))append_line("GUIDE72 ROLLBACK_FAILED message hook remains transparent");
        append_line("GUIDE72 INSTALL_FAILED binding hook");return;
    }
    append_line("GUIDE72 INSTALLED bind=0x00028230 send=0x0077ADF4 Show=0x0077B7B4 Enabled=0x0078939D");
}
