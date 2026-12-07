/* selector199.7: dedicated admission object-graph diagnostic.
   Read-only.  The 199.4/199.5 safety guards remain unchanged; this only
   snapshots the object graph when one of the already-proven dedicated
   Party/Game RTTI mismatches is encountered. */
static volatile DWORD g_m211_host_snaps;
static volatile DWORD g_m211_client122_snaps;
static volatile DWORD g_m211_client125_snaps;

static int m211_type_of(DWORD obj,DWORD *td){
    DWORD vt=0,col=0,t=0;
    if(td)*td=0;
    if(!obj || !m119_read(obj,&vt,4) || vt<4)return 0;
    if(!m119_read(vt-4,&col,4) || !col)return 0;
    if(!m119_read(col+12,&t,4) || !t)return 0;
    if(td)*td=t;
    return 1;
}
static const char *m211_type_tag(DWORD td,DWORD base){
    if(!base)return 0;
    if(td==base+0xCFFF94UL)return "PartyConnection";
    if(td==base+0xCFF900UL)return "GameConnection";
    if(td==base+0xD000E0UL)return "PartyClient";
    if(td==base+0xCFF560UL)return "GameClient";
    return 0;
}
static void m211_words(const char *tag,DWORD root,DWORD start,DWORD bytes){
    DWORD w[32],count,line,i;char b[700],*p;
    if(!root)return;if(bytes>sizeof(w))bytes=sizeof(w);bytes&=~3UL;
    if(!bytes || !m119_read(root+start,w,bytes))return;
    count=bytes/4;
    for(line=0;line<count;line+=8){
        p=b;p=m109_cat(p,"M211WORDS ");p=m109_cat(p,tag);
        p=m109_cat(p," root=");p=m109_hex(p,root);
        p=m109_cat(p," off=");p=m109_hex(p,start+line*4);
        for(i=line;i<count && i<line+8;i++){p=m109_cat(p," ");p=m109_hex(p,w[i]);}
        *p=0;m109_atomic_line(b);
    }
}
static void m211_scan_region(const char *tag,DWORD root,DWORD start,DWORD bytes){
    DWORD vals[256],seen[24],seen_n=0,count,i,cand,td,base;
    const char *kind;char b[420],*p;
    if(!root)return;if(bytes>sizeof(vals))bytes=sizeof(vals);bytes&=~3UL;
    if(!bytes || !m119_read(root+start,vals,bytes))return;
    base=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");count=bytes/4;
    for(i=0;i<count;i++){
        cand=vals[i];if(cand<0x00010000UL || (cand&3UL))continue;
        if(!m211_type_of(cand,&td) || !(kind=m211_type_tag(td,base)))continue;
        {DWORD j,dup=0;for(j=0;j<seen_n;j++)if(seen[j]==cand){dup=1;break;}if(dup)continue;}
        if(seen_n<24)seen[seen_n++]=cand;else break;
        p=b;p=m109_cat(p,"M211PTR ");p=m109_cat(p,tag);
        p=m109_cat(p," root=");p=m109_hex(p,root);
        p=m109_cat(p," off=");p=m109_hex(p,start+i*4);
        p=m109_cat(p," ptr=");p=m109_hex(p,cand);
        p=m109_cat(p," td=");p=m109_hex(p,td);
        p=m109_cat(p," type=");p=m109_cat(p,kind);*p=0;m109_atomic_line(b);
    }
}
static void m211_host_snapshot(DWORD tx,DWORD owner,DWORD link,DWORD input){
    char b[420],*p=b;
    if(g_m211_host_snaps++>=2)return;
    p=m109_cat(p,"M211HOST snap=");p=m109_hex(p,g_m211_host_snaps);
    p=m109_cat(p," tx=");p=m109_hex(p,tx);p=m109_cat(p," owner=");p=m109_hex(p,owner);
    p=m109_cat(p," link=");p=m109_hex(p,link);p=m109_cat(p," partyConn=");p=m109_hex(p,input);*p=0;m109_atomic_line(b);
    m211_words("host.owner8080",owner,0x8040,0x80);
    m211_words("host.link",link,0,0x80);
    m211_words("host.partyConn",input,0,0x80);
    m211_scan_region("host.owner-near8080",owner,0x7F80,0x200);
    m211_scan_region("host.link",link,0,0x200);
    m211_scan_region("host.partyConn",input,0,0x200);
}
static void m211_client122_snapshot(DWORD receiver,DWORD gameClient,DWORD gameConn,DWORD message){
    char b[420],*p=b;
    if(g_m211_client122_snaps++>=2)return;
    p=m109_cat(p,"M211CLIENT122 snap=");p=m109_hex(p,g_m211_client122_snaps);
    p=m109_cat(p," receiver=");p=m109_hex(p,receiver);p=m109_cat(p," gameClient=");p=m109_hex(p,gameClient);
    p=m109_cat(p," gameConn=");p=m109_hex(p,gameConn);p=m109_cat(p," message=");p=m109_hex(p,message);*p=0;m109_atomic_line(b);
    m211_words("client.receiver",receiver,0,0x80);
    m211_words("client.gameClient",gameClient,0,0x80);
    m211_words("client.gameConn",gameConn,0,0x80);
    m211_scan_region("client.receiver",receiver,0,0x300);
    m211_scan_region("client.gameClient",gameClient,0,0x300);
    m211_scan_region("client.gameConn",gameConn,0,0x300);
}
static void m211_client125_snapshot(DWORD gameConn,DWORD edi,DWORD esi,DWORD ebp){
    char b[420],*p=b;
    if(g_m211_client125_snaps++>=1)return;
    p=m109_cat(p,"M211CLIENT125 gameConn=");p=m109_hex(p,gameConn);
    p=m109_cat(p," edi=");p=m109_hex(p,edi);p=m109_cat(p," esi=");p=m109_hex(p,esi);p=m109_cat(p," ebp=");p=m109_hex(p,ebp);*p=0;m109_atomic_line(b);
    m211_scan_region("client125.edi",edi,0,0x100);
    m211_scan_region("client125.esi",esi,0,0x100);
    m211_scan_region("client125.ebp",ebp,0,0x100);
}
