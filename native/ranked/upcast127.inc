/* Selector127 diagnostic only: observe the __RTDynamicCast at RVA 3150B6.
   Its return value is assigned directly to ESI and later used as ESI+0xA8.
   Healthy original-GFWL reference: Netlib::User -> PCNetwork::GameUser,
   dynamic type PCNetwork::GameUser, non-NULL return equal to input.
   This observer does not alter the cast result or caller behavior. */
static DWORD g_m127_target,g_m127_continue,g_m127_inst,g_m127_hits;
static void m127_name_line(const char *tag,DWORD td){
    char name[96],b[180],*p=b;DWORD i;
    if(!td || !m119_read(td+8,name,95))return;
    name[95]=0;
    for(i=0;i<95 && name[i];i++)if((BYTE)name[i]<32 || (BYTE)name[i]>126)name[i]='?';
    p=m109_cat(p,tag);p=m109_cat(p,name);*p=0;m109_atomic_line(b);
}
static void m127_capture(DWORD *fr){
    DWORD args[5]={0},vt=0,col=0,td=0,valid=0,ebp50=0,ebp54=0;
    char b[1100],*p=b;
    valid=m119_read((DWORD)(ULONG_PTR)(fr+9),args,20);
    if(valid && args[0] && m119_read(args[0],&vt,4) && vt>=4 &&
       m119_read(vt-4,&col,4) && col)m119_read(col+12,&td,4);
    if(fr[2]){m119_read(fr[2]+0x50,&ebp50,4);m119_read(fr[2]+0x54,&ebp54,4);}
    if(g_m127_hits++>=64 && fr[7])return;
    p=m109_cat(p,"M127UPCAST input=");p=m109_hex(p,args[0]);
    p=m109_cat(p," result=");p=m109_hex(p,fr[7]);
    p=m109_cat(p," vfdelta=");p=m109_hex(p,args[1]);
    p=m109_cat(p," srcTD=");p=m109_hex(p,args[2]);
    p=m109_cat(p," dstTD=");p=m109_hex(p,args[3]);
    p=m109_cat(p," isref=");p=m109_hex(p,args[4]);
    p=m109_cat(p," dynTD=");p=m109_hex(p,td);
    p=m109_cat(p," vt=");p=m109_hex(p,vt);
    p=m109_cat(p," args_ok=");p=m109_hex(p,valid);
    p=m109_cat(p," ebp=");p=m109_hex(p,fr[2]);
    p=m109_cat(p," ebp50=");p=m109_hex(p,ebp50);
    p=m109_cat(p," ebp54=");p=m109_hex(p,ebp54);
    p=m109_cat(p," edi=");p=m109_hex(p,fr[0]);
    p=m109_cat(p," esi_before=");p=m109_hex(p,fr[1]);
    p=m109_cat(p," ebx=");p=m109_hex(p,fr[4]);
    p=m109_cat(p," edx=");p=m109_hex(p,fr[5]);
    p=m109_cat(p," ecx=");p=m109_hex(p,fr[6]);
    *p=0;m109_atomic_line(b);
    m127_name_line("M127TYPE src=",args[2]);
    m127_name_line("M127TYPE dst=",args[3]);
    m127_name_line("M127TYPE dyn=",td);
    if(!fr[7]){
        p=b;p=m109_cat(p,"M127NULL upstream cast returned NULL; later ESI becomes NULL input=");
        p=m109_hex(p,args[0]);p=m109_cat(p," dynTD=");p=m109_hex(p,td);
        p=m109_cat(p," ebp50=");p=m109_hex(p,ebp50);*p=0;m109_atomic_line(b);
    }
}
__declspec(naked) static void m127_wrap(void){__asm{
    call dword ptr [g_m127_target]
    pushfd
    pushad
    mov eax,esp
    push eax
    call m127_capture
    add esp,4
    popad
    popfd
    jmp dword ptr [g_m127_continue]
}}
static void install_m127(void){
    BYTE *exe,*site;DWORD i,old,tmp;
    static const BYTE sig[8]={0xE8,0x8B,0x47,0x27,0x00,0x8B,0x55,0x54};
    if(g_m127_inst)return;
    exe=(BYTE*)find_module("Shadowrun.exe");if(!exe)return;site=exe+0x3150B6;
    for(i=0;i<8;i++)if(site[i]!=sig[i]){append_line("M127INSTALL signature mismatch; not installed");return;}
    g_m127_target=(DWORD)(ULONG_PTR)(exe+0x589846);
    g_m127_continue=(DWORD)(ULONG_PTR)(site+5);
    if(!pVirtualProtect(site,5,0x40,&old)){append_line("M127INSTALL protect failed");return;}
    site[0]=0xE9;*(DWORD*)(site+1)=(DWORD)(ULONG_PTR)m127_wrap-(DWORD)(ULONG_PTR)(site+5);
    pVirtualProtect(site,5,old,&tmp);g_m127_inst=1;
    append_line("M127INSTALL upstream User->GameUser cast observer at RVA 3150B6; diagnostic only");
}
