/* At getter RVA 23D480, return RVA 288B5D identifies function RVA 288A80.
   Its prologue and the getter's pushed argument place its caller at ESP+B8.
   M118 stopped at 32 DWORDs; the needed return address is slot 46.
   Read-only diagnostic: no exception-context or game-state modifications. */
typedef BOOL (STDCALL *M119_RPM)(HANDLE,const void*,void*,DWORD,DWORD*);
static M119_RPM g_m119_rpm;
static int m119_read(DWORD address,void *out,DWORD bytes){
    DWORD got=0;
    if(!g_m119_rpm && pGetProcAddress)
        g_m119_rpm=(M119_RPM)pGetProcAddress(find_module("kernel32.dll"),"ReadProcessMemory");
    return g_m119_rpm && g_m119_rpm((HANDLE)(ULONG_PTR)0xFFFFFFFFUL,
        (const void*)(ULONG_PTR)address,out,bytes,&got) && got==bytes;
}
static void m119_code(const char *tag,DWORD address){
    DWORD words[32],i,line;char b[700],*p;
    if(!m119_read(address,words,sizeof(words))){append_line("M119CODE read failed");return;}
    for(line=0;line<2;line++){
        p=b;p=m109_cat(p,tag);p=m109_cat(p," base=");p=m109_hex(p,address+line*64);
        for(i=line*16;i<(line+1)*16;i++){p=m109_cat(p," ");p=m109_hex(p,words[i]);}
        *p=0;m109_atomic_line(b);
    }
}
static void m119_readav_extra(M103_CONTEXT32 *c){
    char b[900],*p;DWORD sp[64],i,q,line,base,size,cand;BYTE *exe;
    if(!c)return;
    exe=(BYTE*)find_module("Shadowrun.exe");base=(DWORD)(ULONG_PTR)exe;
    if(!exe || c->Eip!=base+0x23D480UL)return;
    size=*(DWORD*)(exe+*(DWORD*)(exe+0x3C)+24+56);
    p=b;p=m109_cat(p,"M119READAV base=");p=m109_hex(p,base);
    p=m109_cat(p," eip=");p=m109_hex(p,c->Eip);
    p=m109_cat(p," esp=");p=m109_hex(p,c->Esp);
    p=m109_cat(p," ecx=");p=m109_hex(p,c->Ecx);
    p=m109_cat(p," ebp=");p=m109_hex(p,c->Ebp);
    *p=0;m109_atomic_line(b);
    for(line=0;line<4;line++){
        if(!m119_read(c->Esp+line*64,sp+line*16,64)){
            append_line("M119STACK read failed; stopped");return;
        }
        p=b;p=m109_cat(p,"M119STACK first_slot=");p=m109_hex(p,line*16);
        for(i=line*16;i<(line+1)*16;i++){p=m109_cat(p," ");p=m109_hex(p,sp[i]);}
        *p=0;m109_atomic_line(b);
    }
    if(sp[0]==base+0x288B5DUL){
        p=b;p=m109_cat(p,"M119FRAME function_rva=0x00288A80 caller=");p=m109_hex(p,sp[46]);
        p=m109_cat(p," saved_ebp=");p=m109_hex(p,sp[5]);
        p=m109_cat(p," arg0=");p=m109_hex(p,sp[47]);
        *p=0;m109_atomic_line(b);
        if(sp[46]>=base+64 && sp[46]-base<size)
            m119_code("M119PARENT",sp[46]-64);
    }
    for(q=0;q<64;q++){
        cand=sp[q];
        if(cand>=base+32 && cand-base<size){
            p=b;p=m109_cat(p,"M119CANDIDATE slot=");p=m109_hex(p,q);
            p=m109_cat(p," ret=");p=m109_hex(p,cand);
            p=m109_cat(p," rva=");p=m109_hex(p,cand-base);
            *p=0;m109_atomic_line(b);
            m119_code("M119CODE",cand-32);
        }
    }
}
