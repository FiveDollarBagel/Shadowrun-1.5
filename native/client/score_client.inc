/* Only self-observations from the current authenticated dedicated session.
 * Reports use the game's existing sender, never a local trace file. */
#define SCORE_TAG 0x31524353UL
typedef struct {DWORD match[4],entity,round,phase,fired,hit;} SCORE_POINT;
static struct {HANDLE session;XUID uid;BYTE sid[8],key[32];SOCKADDR_IN target;DWORD seq,paired,await_party;} score_peer;
static struct {SCORE_POINT last;DWORD valid,tick;} score_last[2];
static BYTE score_frames[32][HOST_WIRE_SIZE];static DWORD score_head,score_count,score_lost,score_pump_tick,score_poll_tick;
static volatile DWORD score_enabled,score_pending;
static void score_clear(void){
    __atomic_store_n(&score_enabled,0,__ATOMIC_RELEASE);
    host_wipe(&score_peer,sizeof(score_peer));mem_zero(score_last,sizeof(score_last));
    score_count=score_head=score_lost=0;__atomic_store_n(&score_pending,0,__ATOMIC_RELEASE);
}
static void score_offer(const BYTE*p){
    score_clear();if(!g_a2_target||rd32le(p+64)!=SCORE_TAG)return;
    memcpy(score_peer.sid,g_host_client.sid,8);memcpy(score_peer.key,p+64,32);
    score_peer.uid=g_host_client.xuid;score_peer.target=g_host_client.target;score_peer.paired=1;
}
/* The browser guest creates a local party XSession for the remote match.
 * The handle owns teardown. Its generated SID is unrelated to the game SID. */
static void score_launch(void){
    if(g_a2_target&&score_peer.paired&&!score_peer.session&&
       score_peer.uid==g_host_client.xuid&&host_equal(score_peer.sid,g_host_client.sid,8))
        score_peer.await_party=1;
}
static void score_begin(DWORD flags,const BYTE *sid,HANDLE session){
    if(!session||score_peer.session||!score_peer.paired)return;
    if(flags==5){
        if(!score_peer.await_party)return;
    }else if((flags&1)||!sid||!host_equal(sid,score_peer.sid,8))return;
    score_peer.await_party=0;score_peer.session=session;
    __atomic_store_n(&score_enabled,1,__ATOMIC_RELEASE);
}
/* Called under the admission lock. Confirm the connected native game ID before
 * recording or sending on either handle route, including after a room change. */
static int score_room_current(void){
    return g_remote_dedicated_active&&!g_dedicated_advert_active&&
        rules_native_guest_room(rd32le(score_peer.sid),rd32le(score_peer.sid+4));
}
static void score_sample(DWORD player,DWORD view){
    if(!__atomic_load_n(&score_enabled,__ATOMIC_ACQUIRE)||!g_remote_dedicated_active||!player)return;
    DWORD b=g_fov_base,now=pGetTickCount();
    if(!view&&now-score_poll_tick<125)return;
    if(!view)score_poll_tick=now;
    DWORD game=pbw1_word(b+0xe7905c);
    if(!game||pbw1_word(b+0x153e588)!=7||pbw1_word(player)!=b+0xb4b874||*((BYTE*)player+0x21a))return;
    XUID uid=rd64le((BYTE*)player+0xa8);
    SCORE_POINT cur;memcpy(cur.match,(void*)(b+0x153f590),16);
    cur.entity=pbw1_word(player+4);cur.round=pbw1_word(game+0xc8);cur.phase=pbw1_word(game+0xa8);
    cur.fired=pbw1_word(player+0x478);cur.hit=pbw1_word(player+0x47c);
    host_lock();
    if(!score_enabled||uid!=score_peer.uid||!score_room_current()){host_unlock();return;}
    SCORE_POINT prev=score_last[view].last;
    DWORD fresh=!score_last[view].valid||!host_equal((BYTE*)prev.match,(BYTE*)cur.match,16)||prev.entity!=cur.entity;
    DWORD why=fresh?1:(cur.fired<prev.fired||cur.hit<prev.hit)?2:(cur.round!=prev.round||cur.phase!=prev.phase)?3:now-score_last[view].tick>=5000?4:0;
    score_last[view].last=cur;score_last[view].valid=1;
    if(why){score_last[view].tick=now;if(!++score_peer.seq)score_peer.seq=1;
        if(score_count<32){
            BYTE *p=score_frames[(score_head+score_count++)&31];mem_zero(p,HOST_WIRE_SIZE);
            wr32le(p,HOST_MAGIC);p[4]=1;p[5]=8;memcpy(p+8,score_peer.sid,8);
            wr32le(p+16,score_peer.seq);wr64le(p+20,uid);memcpy(p+28,cur.match,16);
            wr32le(p+44,cur.round);wr32le(p+48,cur.phase);wr32le(p+52,cur.fired);wr32le(p+56,cur.hit);
            wr32le(p+60,fresh?cur.fired:prev.fired);wr32le(p+64,fresh?cur.hit:prev.hit);
            wr32le(p+68,(why<<8)|view);wr32le(p+72,cur.entity);wr32le(p+76,score_lost);score_lost=0;
            host_hmac(score_peer.key,p,80,p+80);__atomic_store_n(&score_pending,1,__ATOMIC_RELEASE);
        }else score_lost++;
    }
    host_unlock();
}
static void score_pump(void){
    if(!__atomic_load_n(&score_pending,__ATOMIC_ACQUIRE))return;
    DWORD now=pGetTickCount();if(now-score_pump_tick<100)return;
    BYTE p[HOST_WIRE_SIZE];SOCKADDR_IN to;host_lock();
    if(!score_enabled||!score_count||!score_room_current()){host_unlock();return;}
    memcpy(p,score_frames[score_head],sizeof(p));to=score_peer.target;score_head=(score_head+1)&31;
    if(!--score_count)__atomic_store_n(&score_pending,0,__ATOMIC_RELEASE);
    score_pump_tick=now;host_unlock();host_send(p,&to);
}
static DWORD score_row_cont;
__declspec(naked) static void score_row_hook(void){__asm{
    pushfd
    cmp dword ptr [score_enabled],0
    je resume_row
    pushad
    mov ebx,esp
    sub esp,220h
    and esp,-16
    fxsave [esp]
    fninit
    cld
    push 1
    push esi
    call score_sample
    add esp,8
    fxrstor [esp]
    mov esp,ebx
    popad
resume_row:
    popfd
    mov eax,[esi+478h]
    jmp dword ptr [score_row_cont]
}}
static void score_install(DWORD b){
    static const BYTE expected[]={0x8b,0x86,0x78,4,0,0,0x89,0x87,8,1,0,0};
    BYTE patch[6]={0xe9,0,0,0,0,0x90};
    if(!b||!guide72_signature(b+0x360033,expected,sizeof(expected)))return;
    score_row_cont=b+0x360039;wr32le(patch+1,(DWORD)score_row_hook-(b+0x360038));
    guide72_patch(b+0x360033,patch,6);
}
