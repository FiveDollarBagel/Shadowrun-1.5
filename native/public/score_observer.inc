/* The existing dedicated heartbeat reads its own process using ReadProcessMemory.
 * Native objects can disappear mid-sample. A failed read or changed handle
 * drops that sample, and can never synthesize a zero stat or dereference a stale pointer. */
typedef BOOL (STDCALL *SCORE_READ)(HANDLE,const void*,void*,DWORD,DWORD*);
static SCORE_READ score_read;static SCORE_ROW score_prior[16];static DWORD score_slot_tick[16];
static int score_bytes(DWORD a,void*out,DWORD n){DWORD got=0;return a>0xffffUL&&a+n>=a&&score_read((HANDLE)(ULONG_PTR)-1,(void*)a,out,n,&got)&&got==n;}
static int score_word(DWORD a,DWORD*out){return score_bytes(a,out,4);}
static int score_ref(DWORD base,DWORD h,DWORD*out){DWORD pair[2];if(!h||!score_bytes(base+0xde8cf0+(h&65535)*8,pair,8)||pair[1]!=h||!pair[0])return 0;*out=pair[0];return 1;}
static char *score_kv(char*p,const char*name,DWORD n){p=m109_cat(p,name);return m109_hex(p,n);}
static void score_line(const SCORE_ROW*r,const char *source){
    char buf[510],*p=m109_cat(buf,"MATCHSTAT source=");p=m109_cat(p,source);p=score_kv(p," tick=",r->ms);
    p=m109_cat(p," match=");for(DWORD i=0;i<4;i++)p=m109_hex(p,r->match[i]);
    p=m109_cat(p," player=");p=m109_hex(p,r->id[1]);p=m109_hex(p,r->id[0]);p=score_kv(p," entity=",r->entity);
    p=score_kv(p," round=",r->round);p=score_kv(p," phase=",r->phase);p=score_kv(p," fired=",r->fired);
    p=score_kv(p," hit=",r->hit);p=score_kv(p," prior_fired=",r->before);p=score_kv(p," prior_hit=",r->before_hit);
    p=score_kv(p," reason=",r->kind>>8);p=score_kv(p," seq=",r->seq);p=score_kv(p," gaps=",r->lost);*p=0;m109_atomic_line(buf);
}
static void score_authority(DWORD b,DWORD now){
    DWORD con=b+0x153e520,game,game2,mode,phase,state,round,teamvec,nt,seen=0;
    DWORD match[4],match2[4],teamids[16];SCORE_ROW sample[16];
    if(!score_word(con+0x68,&state)||state!=7||!score_word(b+0xe7905c,&game)||!game||
       !score_word(game,&mode)||(mode!=b+0xb486b4&&mode!=b+0xb489a4&&mode!=b+0xb48c84)||
       !score_bytes(con+0xfb8+0xb8,match,16)||!score_word(game+0xc8,&round)||!score_word(game+0xa8,&phase)||
       !score_word(game+0x48,&nt)||nt>16||!nt||!score_word(game+0x44,&teamvec)||!score_bytes(teamvec,teamids,nt*4))return;
    for(DWORD t=0;t<nt;t++){DWORD team,head,node,walk=0,vt;
        if(!score_ref(b,teamids[t],&team)||!score_word(team,&vt)||vt!=b+0xb21b34||
           !score_word(team+0x20,&head)||!score_word(head,&node))return;
        while(node!=head){DWORD link[3],p,handle,again;BYTE exclude;
            if(++walk>16||!score_bytes(node,link,12)||!score_ref(b,link[2],&p)||!score_word(p,&vt))return;
            node=link[0];if(vt!=b+0xb4b874)continue;
            if(!score_bytes(p+0x21a,&exclude,1)||exclude)continue;
            if(seen==16)return;SCORE_ROW*r=&sample[seen];mem_zero(r,sizeof(*r));
            for(DWORD j=0;j<seen;j++)if(sample[j].entity==link[2])return;
            if(!score_bytes(p+0xa8,r->id,8)||!(r->id[0]|r->id[1])||!score_bytes(p+0x478,&r->fired,8)||
               !score_word(p+4,&handle)||handle!=link[2]||!score_ref(b,link[2],&again)||again!=p)return;
            r->entity=handle;r->ms=now;r->round=round;r->phase=phase;memcpy(r->match,match,16);seen++;
        }
    }
    if(!score_word(b+0xe7905c,&game2)||game2!=game||!score_word(game+0xc8,&state)||state!=round||
       !score_word(game+0xa8,&state)||state!=phase||!score_bytes(con+0xfb8+0xb8,match2,16)||!host_equal((BYTE*)match,(BYTE*)match2,16))return;
    DWORD used=0;
    for(DWORD i=0;i<seen;i++){
        SCORE_ROW*r=&sample[i];DWORD k=0;for(;k<16;k++)if(score_prior[k].entity==r->entity&&host_equal((BYTE*)r->id,(BYTE*)score_prior[k].id,8)&&host_equal((BYTE*)match,(BYTE*)score_prior[k].match,16))break;
        if(k<16)used|=1UL<<k;
    }
    for(DWORD i=0;i<seen;i++){
        SCORE_ROW*r=&sample[i];DWORD k=0;for(;k<16;k++)if(score_prior[k].entity==r->entity&&host_equal((BYTE*)r->id,(BYTE*)score_prior[k].id,8)&&host_equal((BYTE*)match,(BYTE*)score_prior[k].match,16))break;
        int fresh=k==16;
        if(fresh){for(k=0;k<16&&(used&(1UL<<k));k++);if(k==16)return;used|=1UL<<k;}
        SCORE_ROW*old=&score_prior[k];
        r->before=fresh?r->fired:old->fired;r->before_hit=fresh?r->hit:old->hit;
        DWORD why=fresh?1:(r->fired<old->fired||r->hit<old->hit)?2:(r->round!=old->round||r->phase!=old->phase)?3:now-score_slot_tick[k]>=5000?4:0;
        r->kind=why<<8;if(why){score_line(r,"server");score_slot_tick[k]=now;}*old=*r;
    }
}
static void score_flush(void){
    if(!g_dedicated_advert_active||!pGetTickCount)return;
    static SCORE_ROW rows[64];DWORD n,lost;host_lock();n=score_count>64?64:score_count;
    for(DWORD i=0;i<n;i++)rows[i]=score_received[(score_head+i)&255];
    score_head=(score_head+n)&255;score_count-=n;lost=score_lost;score_lost=0;host_unlock();
    if(lost){char s[80],*p=score_kv(s,"MATCHSTAT capture_gap=",lost);*p=0;m109_atomic_line(s);}
    for(DWORD i=0;i<n;i++)score_line(&rows[i],(rows[i].kind&255)?"client_row":"client_counter");
    if(!score_read&&pGetProcAddress)score_read=(SCORE_READ)pGetProcAddress(find_module("kernel32.dll"),"ReadProcessMemory");
    if(score_read)score_authority(ct_title_base(),pGetTickCount());
}
