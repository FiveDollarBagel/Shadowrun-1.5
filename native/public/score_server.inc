#define SCORE_TAG 0x31524353UL
typedef struct {DWORD ms,seq,id[2],match[4],round,phase,fired,hit,before,before_hit,kind,entity,lost;} SCORE_ROW;
static SCORE_ROW score_received[256];static DWORD score_head,score_count,score_lost;
static void score_grant(HOST_GRANT *g,BYTE *reply){
    if(!g_dedicated_advert_active||!g->score_capable)return;
    if(!g->score_valid){if(!host_random(g->score_key,32))return;wr32le(g->score_key,SCORE_TAG);g->score_valid=1;}
    memcpy(reply+64,g->score_key,32);
}
static void score_receive(const BYTE*p,const SOCKADDR_IN*from,DWORD now){
    if(!g_dedicated_advert_active||!g_host_sid_valid||!host_equal(p+8,g_host_sid,8))return;
    DWORD kind=rd32le(p+68),seq=rd32le(p+16);
    if((kind&255)>1||(kind>>8)<1||(kind>>8)>4||!seq)return;
    HOST_GRANT*g=host_grant_find(from);
    if(!g||!g->authorized||!g->score_valid||g->xuid!=rd64le(p+20)||
        (g->score_seq&&(LONG)(seq-g->score_seq)<=0))return;
    BYTE mac[32];host_hmac(g->score_key,p,80,mac);if(!host_equal(p+80,mac,32))return;
    DWORD gap=g->score_seq?seq-g->score_seq-1:seq-1;g->score_seq=seq;
    if(score_count==256){score_lost++;return;}
    SCORE_ROW*r=&score_received[(score_head+score_count++)&255];r->ms=now;r->seq=seq;
    memcpy(r->id,p+20,8);memcpy(r->match,p+28,16);r->round=rd32le(p+44);r->phase=rd32le(p+48);
    r->fired=rd32le(p+52);r->hit=rd32le(p+56);r->before=rd32le(p+60);r->before_hit=rd32le(p+64);
    r->kind=kind;r->entity=rd32le(p+72);r->lost=gap>rd32le(p+76)?gap:rd32le(p+76);
}
