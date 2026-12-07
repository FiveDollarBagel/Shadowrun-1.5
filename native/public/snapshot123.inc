/* Dedicated crash file: avoids the shared trace's seek/write races.
   Uses the existing exception guard; never changes CONTEXT or game state. */
static char g_m123_buf[32768];
static char *g_m123_p;
static void m123_field(const char *key,DWORD v){
    if(g_m123_p-g_m123_buf>32500)return;
    g_m123_p=m109_cat(g_m123_p,key);g_m123_p=m109_hex(g_m123_p,v);
}
static void m123_newline(void){g_m123_p=m109_cat(g_m123_p,"\r\n");}
static void m123_words(const char *tag,DWORD addr,DWORD count){
    DWORD words[16],i;
    if(count>16 || g_m123_p-g_m123_buf>32000)return;
    g_m123_p=m109_cat(g_m123_p,tag);m123_field(" addr=",addr);
    if(m119_read(addr,words,count*4)){
        for(i=0;i<count;i++)m123_field(" ",words[i]);
    }else g_m123_p=m109_cat(g_m123_p," READ_FAILED");
    m123_newline();
}
static void m123_snapshot(M103_CONTEXT32 *c,DWORD code,DWORD access,DWORD fault){
    char fn[]="Shadowrun_crash_00000000.txt";
    const char *hex="0123456789ABCDEF";
    DWORD base=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe"),pid,i,sp[64],n=0,w=0;
    HANDLE h;
    if(!c||!pCreateFileA||!pWriteFile||!pCloseHandle)return;
    pid=pGetCurrentProcessId?pGetCurrentProcessId():0;
    for(i=0;i<8;i++)fn[16+i]=hex[(pid>>(28-4*i))&15];
    g_m123_p=g_m123_buf;
    g_m123_p=m109_cat(g_m123_p,"M123 independent crash snapshot; selector124\r\n");
    m123_field("pid=",pid);m123_field(" base=",base);m123_field(" code=",code);
    m123_field(" access=",access);m123_field(" fault=",fault);m123_newline();
    m123_field("eip=",c->Eip);m123_field(" esp=",c->Esp);m123_field(" flags=",c->EFlags);m123_newline();
    m123_field("eax=",c->Eax);m123_field(" ecx=",c->Ecx);m123_field(" edx=",c->Edx);m123_field(" ebx=",c->Ebx);m123_newline();
    m123_field("esi=",c->Esi);m123_field(" edi=",c->Edi);m123_field(" ebp=",c->Ebp);m123_newline();
    for(i=0;i<4;i++){
        m123_words("STACK",c->Esp+i*64,16);
        if(m119_read(c->Esp+i*64,sp+i*16,64))n+=16;else break;
    }
    if(c->Eip>=32){m123_words("FAULT_CODE",c->Eip-32,16);m123_words("FAULT_CODE",c->Eip+32,16);}
    /* Candidates, not a formal unwind. Limit to original executable's .text. */
    for(i=0;i<n;i++)if(sp[i]>=base+0x1000 && sp[i]<base+0xA00000){
        m123_field("CANDIDATE slot=",i);m123_field(" value=",sp[i]);m123_newline();
        m123_words("CALLER_CODE",sp[i]-32,16);
    }
    *g_m123_p=0;
    h=pCreateFileA(fn,0x40000000UL,3,0,2,0x80,0);
    if((LONG)(ULONG_PTR)h==-1){m109_atomic_line("M123 snapshot file create failed");return;}
    if(!pWriteFile(h,g_m123_buf,(DWORD)(g_m123_p-g_m123_buf),&w,0) || w!=(DWORD)(g_m123_p-g_m123_buf))
        m109_atomic_line("M123 snapshot write incomplete");
    pCloseHandle(h);
}
