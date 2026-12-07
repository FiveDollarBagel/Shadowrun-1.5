/* Only the already selected private host can provide predicted match rules.
   The admission reply gives that guest a per-join key. The guest asks for a
   fixed-size snapshot. No client packet can change a rule on a host. */
#define RULE_TAG 0x34524d50UL /* PMR4 uses damage in HP instead of percent. */
#define RULE_SCHEMA 4
static DWORD rules_guest_bits,rules_owner_bits;
static DWORD rules_poll_active,rules_poll_tick;
static DWORD rules_timer_session; /* Authenticated game join generation owning the local party. */
static DWORD rules_guest_sid[2], rules_link_generation;
static struct {
    BYTE key[32],sid[8];
    XUID uid;
    SOCKADDR_IN endpoint;
    DWORD paired,seq,last_send,last_reply,accepted;
    HANDLE session;
    DWORD await_party;
} rules_peer;

/* The authenticated offer starts polling before the native join. Only the
 * real connected room may consume the snapshot for prediction or display. */
static int rules_guest_room(DWORD *bits){
    DWORD active=__atomic_load_n(&rules_poll_active,__ATOMIC_ACQUIRE);
    if(g_remote_dedicated_active||!active)return 0;
    DWORD lo=__atomic_load_n(&rules_guest_sid[0],__ATOMIC_RELAXED);
    DWORD hi=__atomic_load_n(&rules_guest_sid[1],__ATOMIC_RELAXED);
    if(!rules_native_guest_room(lo,hi))return 0;
    if(bits)*bits=__atomic_load_n(&rules_guest_bits,__ATOMIC_ACQUIRE);
    return active==__atomic_load_n(&rules_poll_active,__ATOMIC_ACQUIRE);
}
static void rules_launch_locked(void){
    if(g_a2_target&&dedicated_guest.selected&&host_equal(dedicated_guest.kid.ab,g_host_client.sid,8))
        dedicated_guest.launching=1;
    score_launch();
    if(rules_peer.paired&&rules_peer.accepted)rules_peer.await_party=1;
}

static void rules_unpair(void){
    __atomic_store_n(&rules_poll_active,0,__ATOMIC_RELEASE);
    __atomic_store_n(&rules_timer_session,0,__ATOMIC_RELEASE);
    host_wipe(&rules_peer,sizeof(rules_peer));
    __atomic_store_n(&rules_guest_bits,0,__ATOMIC_RELEASE);
}
static int rules_view_snapshot(RULE_SET *out){
    int state=0;
    host_lock();
    if(rules_ready&&!g_dedicated_advert_active&&!g_remote_dedicated_active){
        if(host_is_owner()&&g_host_sid_valid){
            if(rules_owner_bits)*out=rules_host;else rules_defaults(out);
            state=2;
        }else if(rules_peer.paired&&rules_guest_room(0)){
            state=1;
            if(rules_peer.accepted){*out=rules_client;state=2;}
        }
    }
    host_unlock();
    return state;
}
static void rules_guest_end(HANDLE session){
    host_lock();if(score_peer.session==session)score_clear();if(rules_peer.session==session)rules_unpair();host_unlock();
}
static void rules_guest_begin(DWORD flags,const BYTE *sid,HANDLE session){
    host_lock();dedicated_guest_begin(flags,sid,session);score_begin(flags,sid,session);
    if(!rules_peer.session&&rules_peer.paired&&!g_remote_dedicated_active&&
       ((flags==5&&rules_peer.await_party)||(!(flags&1)&&host_equal(sid,rules_peer.sid,8)))){
        /* This handle owns teardown only. Its generated identity never
           selects the rules or identifies the remote host. */
        __atomic_store_n(&rules_timer_session,rules_link_generation,__ATOMIC_RELEASE);
        rules_peer.await_party=0;rules_peer.session=session;rules_peer.last_send=host_now()-3000;
        __atomic_store_n(&rules_poll_tick,rules_peer.last_send,__ATOMIC_RELEASE);
    }
    host_unlock();
}
static void rules_offer(HOST_GRANT *g,BYTE *packet){
    if(!rules_ready||!g->rules_capable)return;
    if(!g->rule_key_valid){
        if(!host_random(g->rule_key,32))return;
        wr32le(g->rule_key,RULE_TAG);g->rule_key_valid=1;
    }
    memcpy(packet+64,g->rule_key,32);
}
static void rules_accept_offer(const BYTE *packet){
    rules_unpair();
    if(!rules_ready||g_a2_target||rd32le(packet+64)!=RULE_TAG)return;
    memcpy(rules_peer.key,packet+64,32);
    memcpy(rules_peer.sid,g_host_client.sid,8);
    rules_peer.endpoint=g_host_client.target;rules_peer.uid=g_host_client.xuid;
    __atomic_store_n(&rules_guest_sid[0],rd32le(rules_peer.sid),__ATOMIC_RELAXED);
    __atomic_store_n(&rules_guest_sid[1],rd32le(rules_peer.sid+4),__ATOMIC_RELAXED);
    rules_peer.paired=1;rules_peer.last_send=host_now()-3000;
    __atomic_store_n(&rules_poll_tick,rules_peer.last_send,__ATOMIC_RELEASE);
    if(!++rules_link_generation)++rules_link_generation;
    __atomic_store_n(&rules_poll_active,rules_link_generation,__ATOMIC_RELEASE);
}
/* The HMAC covers direction, schema, SID, serial, XUID and the entire value.
   The unused admission bytes are cleared on construction, including the MAC. */
static void rules_sign(BYTE*p,const BYTE*key){
    BYTE mac[32];host_hmac(key,p,64,mac);memcpy(p+64,mac,32);host_wipe(mac,32);
}
static int rules_auth(const BYTE*p,const BYTE*key){
    BYTE mac[32];host_hmac(key,p,64,mac);int ok=host_equal(mac,p+64,32);
    host_wipe(mac,32);return ok;
}
static void rules_packet(BYTE*p,int op,const BYTE*sid,XUID uid,DWORD seq,DWORD bits,const BYTE*key){
    mem_zero(p,HOST_WIRE_SIZE);wr32le(p,HOST_MAGIC);p[4]=1;p[5]=(BYTE)op;
    memcpy(p+8,sid,8);wr32le(p+16,seq);wr32le(p+20,bits);wr64le(p+24,uid);
    /* Values 0..4 are the boolean flags. 15 little-endian words fit in
       bytes 32..61 of the existing authenticated control message. */
    if(op==7)for(DWORD i=RULE_DAMAGE;i<RULE_TIMER;i++){
        DWORD pos=32+2*(i-RULE_DAMAGE),v=bits?rules_host.value[i]:rules_fields[i].original;
        p[pos]=(BYTE)v;p[pos+1]=(BYTE)(v>>8);
    }
    p[62]=RULE_SCHEMA;p[63]=op==7?(bits?(BYTE)rules_host.value[RULE_TIMER]:4):0;rules_sign(p,key);
}
/* Called under the existing admission lock. */
static void rules_receive(BYTE*p,const SOCKADDR_IN*from,DWORD now){
    DWORD seq=rd32le(p+16),bits=rd32le(p+20);XUID uid=rd64le(p+24);
    if(!rules_ready||!seq||p[62]!=RULE_SCHEMA||(p[5]==6&&p[63]))return;
    if(p[5]==6){
        if(!host_is_owner()||!g_host_sid_valid||!host_equal(p+8,g_host_sid,8)||bits)return;
        HOST_GRANT*g=host_grant_find(from);
        if(!g||(!g->joined&&now-g->tick>10000)||!g->authorized||!g->rule_key_valid||g->xuid!=uid||
           now-g->rule_reply<400||!rules_auth(p,g->rule_key))return;
        BYTE reply[HOST_WIRE_SIZE];g->rule_reply=now;
        rules_packet(reply,7,g_host_sid,uid,seq,rules_owner_bits,g->rule_key);
        host_send(reply,from);
    }else if(rules_peer.paired&&!host_is_owner()&&!g_remote_dedicated_active&&
             (LONG)(rules_peer.seq-seq)>=0&&(!rules_peer.accepted||(LONG)(seq-rules_peer.accepted)>0)&&rules_peer.uid==uid&&
             host_equal(p+8,rules_peer.sid,8)&&rules_auth(p,rules_peer.key)){
        RULE_SET next;rules_defaults(&next);
        next.value[0]=!(bits&1);for(DWORD i=1;i<5;i++)next.value[i]=(bits>>(i+3))&1;
        for(DWORD i=RULE_DAMAGE;i<RULE_TIMER;i++){DWORD j=32+(i-RULE_DAMAGE)*2;next.value[i]=(WORD)(p[j]|((DWORD)p[j+1]<<8));}
        next.value[RULE_TIMER]=p[63];
        if(!rules_range(&next)||bits!=rules_flags(&next))return;
        for(DWORD i=0;i<RULE_COUNT;i++)__atomic_store_n(&rules_client.value[i],next.value[i],__ATOMIC_RELEASE);
        if(!rules_peer.accepted||rules_guest_bits!=bits)host21_lobby_log("HOST RULES guest confirmed",bits,seq,0,0);
        rules_peer.accepted=seq;rules_peer.last_reply=now;
        if(g_host_client.state==6)g_host_client.state=3;
        __atomic_store_n(&rules_guest_bits,bits,__ATOMIC_RELEASE);
    }
}
static void rules_poll(void){
    if(!rules_ready||!__atomic_load_n(&rules_poll_active,__ATOMIC_ACQUIRE))return;
    DWORD now=host_now();BYTE p[HOST_WIRE_SIZE];SOCKADDR_IN target;
    if(now-__atomic_load_n(&rules_poll_tick,__ATOMIC_ACQUIRE)<2500)return;
    host_lock();
    if(!rules_peer.paired||now-rules_peer.last_send<2500){host_unlock();return;}
    /* A missed poll cannot revoke a confirmed rule. Session teardown clears it. */
    rules_peer.last_send=now;__atomic_store_n(&rules_poll_tick,now,__ATOMIC_RELEASE);if(++rules_peer.seq==0)++rules_peer.seq;
    rules_packet(p,6,rules_peer.sid,rules_peer.uid,rules_peer.seq,0,rules_peer.key);
    target=rules_peer.endpoint;
    host_unlock();host_send(p,&target);
}
