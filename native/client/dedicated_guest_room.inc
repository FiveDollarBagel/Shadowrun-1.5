/* Dedicated rematches reuse UDP slots. The selected directory KID owns the
 * guest routes; the retail flags-5 session owns teardown but has its own KID.
 * These lifecycle calls are serialized by host_lock. */
static struct {
    XNKID kid;
    HANDLE owner;
    DWORD selected, launching;
} dedicated_guest;

static int dedicated_guest_mesh_owns(DWORD vip, const XNKID *kid) {
    DWORD i;
    int found=0;
    for(i=0;i<SR176_MAX_PEERS;i++){
        SR176_PEER *p=&g_sr176_peers[i];
        if(!p->used||p->virt_ip!=vip)continue;
        if(!host_equal(p->sid,kid->ab,8))return 0;
        found=1;
    }
    return found;
}

static void dedicated_guest_retire(void) {
    DWORD i;
    XNKID *kid=&dedicated_guest.kid;
    if(!dedicated_guest.selected)return;
    if((g_auto_relay_candidate && auto_relay_kid_equal(kid)) ||
       (g_relay_peer_active && relay_kid_equal(kid)))
        auto_relay_session_reset();
    for(i=0;i<SR_PEER_MAP_MAX;i++){
        SR_PEER_MAP *m=&g_peer_map[i];
        if(!m->active)continue;
        if(!peer_kid_equal(m,kid) &&
           (m->kid_valid||!dedicated_guest_mesh_owns(m->virt_ip,kid)))continue;
        if(g_inbound_hint_virt_ip==m->virt_ip)g_inbound_hint_armed=0;
        m->active=0;
    }
    for(i=0;i<SR176_MAX_PEERS;i++){
        SR176_PEER *p=&g_sr176_peers[i];
        if(p->used&&host_equal(p->sid,kid->ab,8))p->used=0;
    }
    for(i=0;i<SR176_MAX_SESSIONS;i++){
        SR176_SESSION *s=&g_sr176_sessions[i];
        if(s->used&&host_equal(s->sid,kid->ab,8))mem_zero(s,sizeof(*s));
    }
    if(punch_kid_equal(kid))g_punch_host_active=0;
    mem_zero(&dedicated_guest,sizeof(dedicated_guest));
}

static void dedicated_guest_select(const SRD_MATCH *match) {
    int dedicated=loc_is_dedicated(match)&&(match->flags&0x10000000UL);
    SR_SESSION_SLOT *previous=session_from_handle(dedicated_guest.owner);
    /* A later deletion still frees this exact slot. Its session-wide browser
       cleanup already belongs to the new selection, even for private games. */
    if(previous)previous->superseded_guest=1;
    if(dedicated_guest.selected &&
       (!dedicated||!host_equal(dedicated_guest.kid.ab,match->info,8)))
        dedicated_guest_retire();
    if(dedicated){
        /* A fresh attempt can overlap the previous handle for this same room. */
        dedicated_guest.owner=0;
        dedicated_guest.launching=0;
    }
    if(dedicated && !dedicated_guest.selected) {
        memcpy(dedicated_guest.kid.ab,match->info,8);
        dedicated_guest.selected=1;
    }
}

static void dedicated_guest_begin(DWORD flags,const BYTE *kid,HANDLE owner) {
    if(!dedicated_guest.launching || !owner || dedicated_guest.owner)return;
    if(flags!=5 && ((flags&1)||!host_equal(dedicated_guest.kid.ab,kid,8)))return;
    dedicated_guest.launching=0;
    dedicated_guest.owner=owner;
}

/* An outgoing match/party can close while a newer room is obtaining admission
 * or waiting for its local handle. Closing that unrelated handle still goes
 * through the normal per-handle close, without resetting the selected room. */
static int dedicated_guest_delete(HANDLE h) {
    int reset=1;
    SR_SESSION_SLOT *slot;
    host_lock();
    slot=session_from_handle(h);
    if(slot && slot->superseded_guest)reset=0;
    else if(dedicated_guest.selected) {
        if(h&&h==dedicated_guest.owner)dedicated_guest_retire();
        else if(dedicated_guest.owner||dedicated_guest.launching||
                (g_a2_target&&g_host_client.state))reset=0;
    }
    host_unlock();
    return reset;
}
