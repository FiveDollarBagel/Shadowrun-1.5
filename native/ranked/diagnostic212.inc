/* selector199.8: dedicated-host deep object graph diagnostic.
   199.7 proved that the client has a real GameClient/GameConnection pair, while
   the dedicated host's first M120 snapshots exposed only PartyClient and
   PartyConnection in the immediate owner/link graph.  Keep all behavior
   unchanged and scan a wider host graph at a few spaced M120 hits to answer a
   single question: does a GameConnection/GameClient ever exist on the host,
   and if so which root/offset owns it? */
static volatile DWORD g_m212_deep_snaps;
static void m212_scan_chunks(const char *tag,DWORD root,DWORD bytes){
    DWORD off,n;
    if(!root || !bytes)return;
    for(off=0;off<bytes;off+=0x400UL){
        n=bytes-off;if(n>0x400UL)n=0x400UL;
        m211_scan_region(tag,root,off,n);
    }
}
static void m212_host_deep_snapshot(DWORD tx,DWORD owner,DWORD link,DWORD partyConn,DWORD hit){
    char b[420],*p=b;DWORD join=(DWORD)(ULONG_PTR)g_join_mgr;
    /* Sample immediately, after the handshake has had time to advance, and
       again later.  Avoid megabytes of repeated pointer logs. */
    if(!(hit==1 || hit==8 || hit==32) || g_m212_deep_snaps>=3)return;
    ++g_m212_deep_snaps;
    p=m109_cat(p,"M212DEEP snap=");p=m109_hex(p,g_m212_deep_snaps);
    p=m109_cat(p," hit=");p=m109_hex(p,hit);
    p=m109_cat(p," tx=");p=m109_hex(p,tx);
    p=m109_cat(p," owner=");p=m109_hex(p,owner);
    p=m109_cat(p," link=");p=m109_hex(p,link);
    p=m109_cat(p," partyConn=");p=m109_hex(p,partyConn);
    p=m109_cat(p," joinMgr=");p=m109_hex(p,join);*p=0;m109_atomic_line(b);
    /* tx is per-message; owner is the large network owner; link and
       PartyConnection are the local path already proven by 199.7. */
    m212_scan_chunks("hostdeep.tx",tx,0x1000UL);
    m212_scan_chunks("hostdeep.owner",owner,0x10000UL);
    m212_scan_chunks("hostdeep.link",link,0x2000UL);
    m212_scan_chunks("hostdeep.partyConn",partyConn,0x2000UL);
    if(join)m212_scan_chunks("hostdeep.joinMgr",join,0x4000UL);
    append_line("M212DEEP_END");
}
