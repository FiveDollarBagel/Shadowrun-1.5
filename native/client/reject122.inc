/* selector199.5: reject only a confirmed GameClient/GameConnection reaching
   the PartyClient handler with a null cast, and only while joining a directory
   row explicitly marked dedicated. Enter the function's native SEH epilogue. */
static DWORD g_m122_reject;
static DWORD m122_decide(DWORD *fr){
    DWORD input=0,vt=0,col=0,td=0,conn=0,cvt=0,ccol=0,ctd=0;
    DWORD base=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");
    if(!g_remote_dedicated_active || fr[7] || !base)return 0;
    if(!m119_read((DWORD)(ULONG_PTR)(fr+9),&input,4) || !input ||
       !m119_read(input,&vt,4) || vt<4 || !m119_read(vt-4,&col,4) || !col ||
       !m119_read(col+12,&td,4) || td!=base+0xCFF560)return 0;
    if(!fr[0] || !m119_read(fr[0]+0x25C,&conn,4) || !conn ||
       !m119_read(conn,&cvt,4) || cvt<4 || !m119_read(cvt-4,&ccol,4) || !ccol ||
       !m119_read(ccol+12,&ctd,4) || ctd!=base+0xCFF900)return 0;
    m211_client122_snapshot(fr[0],input,conn,fr[1]);
    append_line("M122GUARD dedicated GameClient/GameConnection rejected from PartyClient handler; native exit");
    return 1;
}
