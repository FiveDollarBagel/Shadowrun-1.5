#include "reject125.inc"
/* Selector124: observe the __RTDynamicCast at RVA 2A0BBC which feeds
   lea ecx,[eax+0xF88].  A null cast result becomes ECX=0x00000F88 and
   later reaches RVA 28FA43, so capture the cast without changing behavior. */
static DWORD g_m124_target,g_m124_continue,g_m124_inst,g_m124_hits;
static void m124_name_line(const char *tag,DWORD td){
    char name[96],b[180],*p=b;DWORD i;
    if(!td || !m119_read(td+8,name,95))return;
    name[95]=0;
    for(i=0;i<95 && name[i];i++)if((BYTE)name[i]<32 || (BYTE)name[i]>126)name[i]='?';
    p=m109_cat(p,tag);p=m109_cat(p,name);*p=0;m109_atomic_line(b);
}
static void m124_capture(DWORD *fr){
    DWORD args[5]={0},vt=0,col=0,td=0,valid=0;
    char b[1000],*p=b;
    valid=m119_read((DWORD)(ULONG_PTR)(fr+9),args,20);
    if(valid && args[0] && m119_read(args[0],&vt,4) && vt>=4 &&
       m119_read(vt-4,&col,4) && col)m119_read(col+12,&td,4);
    if(g_m124_hits++>=64 && fr[7])return;
    p=m109_cat(p,"M124CAST input=");p=m109_hex(p,args[0]);
    p=m109_cat(p," result=");p=m109_hex(p,fr[7]);
    p=m109_cat(p," vfdelta=");p=m109_hex(p,args[1]);
    p=m109_cat(p," srcTD=");p=m109_hex(p,args[2]);
    p=m109_cat(p," dstTD=");p=m109_hex(p,args[3]);
    p=m109_cat(p," isref=");p=m109_hex(p,args[4]);
    p=m109_cat(p," dynTD=");p=m109_hex(p,td);
    p=m109_cat(p," vt=");p=m109_hex(p,vt);
    p=m109_cat(p," args_ok=");p=m109_hex(p,valid);
    p=m109_cat(p," edi=");p=m109_hex(p,fr[0]);
    p=m109_cat(p," esi=");p=m109_hex(p,fr[1]);
    p=m109_cat(p," ebp=");p=m109_hex(p,fr[2]);
    p=m109_cat(p," ebx=");p=m109_hex(p,fr[4]);
    p=m109_cat(p," edx=");p=m109_hex(p,fr[5]);
    p=m109_cat(p," ecx=");p=m109_hex(p,fr[6]);
    *p=0;m109_atomic_line(b);
    m124_name_line("M124TYPE src=",args[2]);
    m124_name_line("M124TYPE dst=",args[3]);
    m124_name_line("M124TYPE dyn=",td);
    if(!fr[7]){
        p=b;p=m109_cat(p,"M124NULL cast returned NULL; caller will form ecx=result+F88 input=");
        p=m109_hex(p,args[0]);p=m109_cat(p," dynTD=");p=m109_hex(p,td);*p=0;m109_atomic_line(b);
    }
}
__declspec(naked) static void m124_wrap(void){__asm{
    call dword ptr [g_m124_target]
    pushfd
    pushad
    mov eax,esp
    push eax
    call m124_capture
    add esp,4
    mov eax,esp
    push eax
    call m125_decide
    add esp,4
    test eax,eax
    jnz m125_exit
    popad
    popfd
    jmp dword ptr [g_m124_continue]
m125_exit:
    popad
    popfd
    add esp,20
    jmp dword ptr [g_m125_reject]
}}
static void install_m124(void){
    BYTE *exe,*site;DWORD i,old,tmp;
    static const BYTE sig[8]={0xE8,0x85,0x8C,0x2E,0x00,0x83,0xC4,0x14};
    if(g_m124_inst)return;
    exe=(BYTE*)find_module("Shadowrun.exe");if(!exe)return;site=exe+0x2A0BBC;
    for(i=0;i<8;i++)if(site[i]!=sig[i]){append_line("M124INSTALL signature mismatch; not installed");return;}
    g_m124_target=(DWORD)(ULONG_PTR)(exe+0x589846);
    g_m124_continue=(DWORD)(ULONG_PTR)(site+5);
    { static const BYTE ep[4]={0x5E,0xC2,0x04,0x00};
      for(i=0;i<4;i++)if(exe[0x2A0BD0+i]!=ep[i]){append_line("M125INSTALL epilogue mismatch; guard disabled");return;} }
    g_m125_reject=(DWORD)(ULONG_PTR)(exe+0x2A0BD0);
    if(!pVirtualProtect(site,5,0x40,&old)){append_line("M124INSTALL protect failed");return;}
    site[0]=0xE9;*(DWORD*)(site+1)=(DWORD)(ULONG_PTR)m124_wrap-(DWORD)(ULONG_PTR)(site+5);
    pVirtualProtect(site,5,old,&tmp);g_m124_inst=1;
    append_line("M124INSTALL null-plus-F88 cast observer at RVA 2A0BBC; M125 dedicated-only guard available");
}
