/* Experimental guard for the callback at RVA 289350 only.
   Failed GameConnection cast + positively identified PartyConnection => skip
   its invalid game-only callee. No cast result or success value is fabricated. */
static DWORD g_m120_target,g_m120_continue,g_m120_base,g_m120_inst;
static DWORD g_m120_hits;
static DWORD m120_capture(DWORD *fr){
    DWORD tx=fr[1],owner=0,link=0,input=0,vt=0,col=0,td=0,skip=0,ok=0;
    char b[700],*p=b;
    ok=tx && m119_read(tx+8,&owner,4) && owner &&
       m119_read(owner+0x8080,&link,4) && link &&
       m119_read(link+0x44,&input,4) && input &&
       m119_read(input,&vt,4) && vt>=4 &&
       m119_read(vt-4,&col,4) && col && m119_read(col+12,&td,4);
    skip=ok && !fr[6] && !fr[7] && td==g_m120_base+0xCFFF94UL;
    if(g_m120_hits++<64 || skip){
        p=m109_cat(p,"M120CALL tx=");p=m109_hex(p,tx);
        p=m109_cat(p," owner=");p=m109_hex(p,owner);
        p=m109_cat(p," link=");p=m109_hex(p,link);
        p=m109_cat(p," input=");p=m109_hex(p,input);
        p=m109_cat(p," cast=");p=m109_hex(p,fr[7]);
        p=m109_cat(p," vt=");p=m109_hex(p,vt);
        p=m109_cat(p," td=");p=m109_hex(p,td);
        p=m109_cat(p," reads_ok=");p=m109_hex(p,ok);
        p=m109_cat(p," would_skip_party=");p=m109_hex(p,skip);
        *p=0;m109_atomic_line(b);
    }
    if(skip){
        m211_host_snapshot(tx,owner,link,input);
        m212_host_deep_snapshot(tx,owner,link,input,g_m120_hits);
        append_line("M120GUARD dedicated PartyConnection mismatch skipped invalid GameConnection callback");
    }
    return skip;
}
__declspec(naked) static void m120_wrap(void){__asm{
    pushfd
    pushad
    mov eax,esp
    push eax
    call m120_capture
    add esp,4
    test eax,eax
    jnz m120_skip
    popad
    popfd
    call dword ptr [g_m120_target]
    jmp dword ptr [g_m120_continue]
m120_skip:
    popad
    popfd
    /* The omitted thiscall callee uses RET 4; discard its pushed ESI argument. */
    lea esp,[esp+4]
    jmp dword ptr [g_m120_continue]
}}
static void install_m120(void){
    BYTE *exe,*site;DWORD i,old,tmp;
    static const BYTE sig[14]={0x83,0xC4,0x14,0x56,0x8B,0xC8,0xE8,0x02,0xF7,0xFF,0xFF,0x5E,0xC3,0x56};
    if(g_m120_inst)return;
    exe=(BYTE*)find_module("Shadowrun.exe");if(!exe)return;
    for(i=0;i<14;i++)if(exe[0x289373+i]!=sig[i]){
        append_line("M120INSTALL callback signature mismatch; not installed");return;
    }
    g_m120_base=(DWORD)(ULONG_PTR)exe;
    g_m120_target=g_m120_base+0x288A80;g_m120_continue=g_m120_base+0x28937E;
    site=exe+0x289379;
    if(!pVirtualProtect(site,5,0x40,&old)){append_line("M120INSTALL protect failed");return;}
    site[0]=0xE9;*(DWORD*)(site+1)=(DWORD)(ULONG_PTR)m120_wrap-(DWORD)(ULONG_PTR)(site+5);
    pVirtualProtect(site,5,old,&tmp);
    g_m120_inst=1;append_line("M120INSTALL dedicated PartyConnection callback guard active at RVA 289379");
}
