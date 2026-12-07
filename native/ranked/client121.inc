#include "reject122.inc"
/* Read-only observer of the PartyClient cast at RVA 2A0FFE.
   __RTDynamicCast is cdecl: the original caller still removes all 5 args. */
static DWORD g_m121_target,g_m121_continue,g_m121_inst,g_m121_hits;
static void m121_capture(DWORD *fr){
    DWORD args[5]={0},vt=0,col=0,td=0,connection=0,cvt=0,ccol=0,ctd=0;
    DWORD valid,cv=0,i;char name[96],b[900],*p=b;
    valid=m119_read((DWORD)(ULONG_PTR)(fr+9),args,20);
    if(valid && args[0] && m119_read(args[0],&vt,4) && vt>=4 &&
       m119_read(vt-4,&col,4) && col)m119_read(col+12,&td,4);
    if(fr[0] && m119_read(fr[0]+0x25C,&connection,4) && connection &&
       m119_read(connection,&cvt,4) && cvt>=4 &&
       m119_read(cvt-4,&ccol,4) && ccol)cv=m119_read(ccol+12,&ctd,4);
    if(g_m121_hits++>=64 && fr[7])return;
    p=m109_cat(p,"M121CAST input=");p=m109_hex(p,args[0]);
    p=m109_cat(p," result=");p=m109_hex(p,fr[7]);
    p=m109_cat(p," srcTD=");p=m109_hex(p,args[2]);
    p=m109_cat(p," dstTD=");p=m109_hex(p,args[3]);
    p=m109_cat(p," dynTD=");p=m109_hex(p,td);
    p=m109_cat(p," vt=");p=m109_hex(p,vt);
    p=m109_cat(p," args_ok=");p=m109_hex(p,valid);
    p=m109_cat(p," receiver=");p=m109_hex(p,fr[0]);
    p=m109_cat(p," connection=");p=m109_hex(p,connection);
    p=m109_cat(p," connTD=");p=m109_hex(p,ctd);
    p=m109_cat(p," conn_ok=");p=m109_hex(p,cv);
    p=m109_cat(p," message=");p=m109_hex(p,fr[1]);
    *p=0;m109_atomic_line(b);
    if(td && m119_read(td+8,name,95)){
        name[95]=0;for(i=0;i<95 && name[i];i++)if((BYTE)name[i]<32 || (BYTE)name[i]>126)name[i]='?';
        p=b;p=m109_cat(p,"M121TYPE client=");p=m109_cat(p,name);*p=0;m109_atomic_line(b);
    }
    if(ctd && m119_read(ctd+8,name,95)){
        name[95]=0;for(i=0;i<95 && name[i];i++)if((BYTE)name[i]<32 || (BYTE)name[i]>126)name[i]='?';
        p=b;p=m109_cat(p,"M121TYPE connection=");p=m109_cat(p,name);*p=0;m109_atomic_line(b);
    }
}
__declspec(naked) static void m121_wrap(void){__asm{
    call dword ptr [g_m121_target]
    pushfd
    pushad
    mov eax,esp
    push eax
    call m121_capture
    add esp,4
    mov eax,esp
    push eax
    call m122_decide
    add esp,4
    test eax,eax
    jnz m122_exit
    popad
    popfd
    jmp dword ptr [g_m121_continue]
m122_exit:
    popad
    popfd
    lea esp,[esp+20]
    jmp dword ptr [g_m122_reject]
}}
static void install_m121(void){
    BYTE *exe,*site;DWORD i,old,tmp;
    static const BYTE sig[8]={0xE8,0x43,0x88,0x2E,0x00,0x83,0xC4,0x14};
    if(g_m121_inst)return;
    exe=(BYTE*)find_module("Shadowrun.exe");if(!exe)return;site=exe+0x2A0FFE;
    for(i=0;i<8;i++)if(site[i]!=sig[i]){append_line("M121INSTALL signature mismatch; not installed");return;}
    g_m121_target=(DWORD)(ULONG_PTR)(exe+0x589846);
    g_m121_continue=(DWORD)(ULONG_PTR)(site+5);
    /* Verify the original epilogue before enabling the additional branch. */
    { static const BYTE ep[4]={0x8B,0x4C,0x24,0x10};
      for(i=0;i<4;i++)if(exe[0x2A10D4+i]!=ep[i]){append_line("M122INSTALL epilogue mismatch");return;} }
    g_m122_reject=(DWORD)(ULONG_PTR)(exe+0x2A10D4);
    if(!pVirtualProtect(site,5,0x40,&old)){append_line("M121INSTALL protect failed");return;}
    site[0]=0xE9;*(DWORD*)(site+1)=(DWORD)(ULONG_PTR)m121_wrap-(DWORD)(ULONG_PTR)(site+5);
    pVirtualProtect(site,5,old,&tmp);g_m121_inst=1;
    append_line("M121INSTALL PartyClient cast observer at RVA 2A0FFE; M122 dedicated-only guard available");
}
