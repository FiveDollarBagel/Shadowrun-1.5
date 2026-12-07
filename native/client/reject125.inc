/* selector199.5: reject only the proven GameConnection -> PartyConnection
   mismatch at the cast feeding lea ecx,[eax+0xF88], and only while joining a
   directory row explicitly marked dedicated.  No cast result is fabricated;
   this takes the function's own epilogue. */
static DWORD g_m125_reject;
static DWORD m125_decide(DWORD *fr){
    DWORD args[5]={0},vt=0,col=0,td=0,base=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");
    if(!g_remote_dedicated_active || fr[7] || !base)return 0;
    if(!m119_read((DWORD)(ULONG_PTR)(fr+9),args,20))return 0;
    /* Exact RTTI contract observed by selector124. */
    if(args[2]!=base+0xCF5A08 || args[3]!=base+0xCFFF94)return 0;
    if(!args[0] || !m119_read(args[0],&vt,4) || vt<4 ||
       !m119_read(vt-4,&col,4) || !col || !m119_read(col+12,&td,4))return 0;
    if(td!=base+0xCFF900)return 0;
    m211_client125_snapshot(args[0],fr[0],fr[1],fr[2]);
    append_line("M125GUARD dedicated GameConnection rejected from PartyConnection +F88 path; native exit");
    return 1;
}
