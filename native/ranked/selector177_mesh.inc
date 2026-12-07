/* selector177 Oversize-Safe Peer-Aware Mesh Relay
   ---------------------------------
   This layer is deliberately downstream of selector175's proven endpoint
   translator.  Direct UDP is untouched.  When selector175 resolves a virtual
   peer to the configured directory/relay endpoint, the payload is wrapped in
   an SR76 envelope containing XNKID + stable source/destination peer IDs.

   The directory server consumes SR76 and routes the frame only to the selected
   peer. On receive, this layer strips SR76 and restores the source peer's
   stable 127.78.x.y identity before Shadowrun sees the datagram.
*/

#define SR176_HEADER_BYTES 44UL
#define SR176_MAX_PACKET 16384UL
#define SR176_MAX_PEERS 64UL
#define SR176_MAX_SESSIONS 16UL
#define SR176_OV_MAX 64UL
#define SR176_SYNC_SLOTS 8UL
#define SR176_TYPE_HELLO 1
#define SR176_TYPE_DATA 3
#define SR176_FLAG_HOST 0x0001

typedef struct { DWORD hi,lo; } SR176_PEERID;
typedef struct {
    DWORD used;
    BYTE sid[8];
    SR176_PEERID peer;
    DWORD virt_ip;
    WORD logical_port;
    WORD relay_active;
} SR176_PEER;
typedef struct {
    DWORD used;
    BYTE sid[8];
    DWORD last_hello_tick;
    DWORD last_hello_seq;
} SR176_SESSION;
typedef struct {
    DWORD used;
    void *ov;
    DWORD kind; /* 1=send, 2=recv */
    DWORD payload_len;
} SR176_OV;

static SR176_PEER g_sr176_peers[SR176_MAX_PEERS];
static SR176_SESSION g_sr176_sessions[SR176_MAX_SESSIONS];
static SR176_OV g_sr176_ov[SR176_OV_MAX];
static BYTE g_sr176_send_ov[SR176_OV_MAX][SR176_MAX_PACKET];
static BYTE g_sr176_send_sync[SR176_SYNC_SLOTS][SR176_MAX_PACKET];
static DWORD g_sr176_sync_next=0;
static DWORD g_sr176_seq=0;
static DWORD g_sr176_host_sid_active=0;
static BYTE g_sr176_host_sid[8];

static int sr176_bytes_equal(const BYTE*a,const BYTE*b,DWORD n){DWORD i;if(!a||!b)return 0;for(i=0;i<n;i++)if(a[i]!=b[i])return 0;return 1;}
static void sr176_copy(BYTE*d,const BYTE*s,DWORD n){DWORD i;for(i=0;i<n;i++)d[i]=s?s[i]:0;}
static WORD sr176_rd16be(const BYTE*p){return (WORD)(((WORD)p[0]<<8)|p[1]);}
static DWORD sr176_rd32be(const BYTE*p){return ((DWORD)p[0]<<24)|((DWORD)p[1]<<16)|((DWORD)p[2]<<8)|p[3];}
static void sr176_wr16be(BYTE*p,WORD v){p[0]=(BYTE)(v>>8);p[1]=(BYTE)v;}
static void sr176_wr32be(BYTE*p,DWORD v){p[0]=(BYTE)(v>>24);p[1]=(BYTE)(v>>16);p[2]=(BYTE)(v>>8);p[3]=(BYTE)v;}
/* sin_port is a network-order word stored in a little-endian integer. */
static void sr176_wr_port(BYTE*p,WORD net){p[0]=(BYTE)net;p[1]=(BYTE)(net>>8);}
static WORD sr176_rd_port(const BYTE*p){return (WORD)((WORD)p[0]|((WORD)p[1]<<8));}

/* FNV-1a 64 without requiring compiler 64-bit runtime helpers.  The identity
   intentionally excludes IP/port so direct, NAT and relay endpoint changes do
   not alter the peer identity. */
static void sr176_mul435(DWORD x,DWORD*low,DWORD*carry){
    DWORD a=x&0xFFFFUL,b=x>>16,p0=a*435UL,p1=b*435UL,add=(p1&0xFFFFUL)<<16;
    DWORD l=p0+add;*carry=(p1>>16)+(l<p0?1UL:0UL);*low=l;
}
static SR176_PEERID sr176_peer_id(const BYTE sid[8],const XNADDR*x){
    SR176_PEERID h;DWORD lo,carry,k,j;const BYTE*parts[3];DWORD lens[3];
    h.hi=0xCBF29CE4UL;h.lo=0x84222325UL;
    parts[0]=sid;lens[0]=8;parts[1]=x->abEnet;lens[1]=6;parts[2]=x->abOnline;lens[2]=20;
    for(k=0;k<3;k++)for(j=0;j<lens[k];j++){
        h.lo^=parts[k][j];sr176_mul435(h.lo,&lo,&carry);h.hi=h.hi*435UL+carry+(h.lo<<8);h.lo=lo;
    }
    return h;
}
static int sr176_peerid_equal(SR176_PEERID a,SR176_PEERID b){return a.hi==b.hi&&a.lo==b.lo;}
static void sr176_wr_peer(BYTE*p,SR176_PEERID v){sr176_wr32be(p,v.hi);sr176_wr32be(p+4,v.lo);}
static SR176_PEERID sr176_rd_peer(const BYTE*p){SR176_PEERID v;v.hi=sr176_rd32be(p);v.lo=sr176_rd32be(p+4);return v;}

static void sr176_local_xna(XNADDR*x){
    DWORD tag=local_instance_tag();WORD portNet=g_local_bound_port_net?g_local_bound_port_net:host_to_net_word(3074);
    mem_zero(x,sizeof(*x));x->ina.s_addr=physical_loopback_ip();x->inaOnline.s_addr=physical_loopback_ip();x->wPortOnline=portNet;
    x->abEnet[0]=0x02;x->abEnet[1]=(BYTE)tag;x->abEnet[2]=(BYTE)(tag>>8);x->abEnet[3]=(BYTE)(tag>>16);x->abEnet[4]=(BYTE)(tag>>24);x->abEnet[5]=0x01;
    for(int i=0;i<20;i++)x->abOnline[i]=(BYTE)(0x80+i+(tag&0x1F));
}
static int sr176_host_sid_equal(const BYTE sid[8]){return g_sr176_host_sid_active&&sr176_bytes_equal(sid,g_sr176_host_sid,8);}
static int sr176_relay_ready(void){srd_load_config();return g_srd_cfg.enabled&&g_srd_cfg.ip&&g_srd_cfg.port_net&&g_game_socket!=INVALID_SOCKET&&g_game_port_net;}
static int sr176_is_relay_addr(const void*vp,INT len){
    const SOCKADDR_IN*sa=(const SOCKADDR_IN*)vp;if(!vp||len<(INT)sizeof(SOCKADDR_IN)||sa->sin_family!=AF_INET)return 0;
    return g_srd_cfg.enabled&&sa->sin_addr.s_addr==g_srd_cfg.ip&&sa->sin_port==g_srd_cfg.port_net;
}
static DWORD sr176_tick(void){
    typedef DWORD (STDCALL *P_GetTickCount176)(void);static P_GetTickCount176 f;HMODULE k;
    if(!f){if(!pGetProcAddress)init_kernel();k=find_module("kernel32.dll");if(k&&pGetProcAddress)f=(P_GetTickCount176)pGetProcAddress(k,"GetTickCount");}
    return f?f():0;
}

static SR176_PEER* sr176_peer_by_id(const BYTE sid[8],SR176_PEERID id){
    DWORD i;for(i=0;i<SR176_MAX_PEERS;i++)if(g_sr176_peers[i].used&&sr176_bytes_equal(g_sr176_peers[i].sid,sid,8)&&sr176_peerid_equal(g_sr176_peers[i].peer,id))return &g_sr176_peers[i];return 0;
}
static SR176_PEER* sr176_peer_by_virt(DWORD ip,WORD port){
    DWORD i;SR176_PEER*fallback=0;for(i=0;i<SR176_MAX_PEERS;i++)if(g_sr176_peers[i].used&&g_sr176_peers[i].virt_ip==ip){fallback=&g_sr176_peers[i];if(!port||g_sr176_peers[i].logical_port==port)return &g_sr176_peers[i];}return fallback;
}
static SR176_PEER* sr176_peer_alloc(void){
    DWORD i;for(i=0;i<SR176_MAX_PEERS;i++)if(!g_sr176_peers[i].used){mem_zero(&g_sr176_peers[i],sizeof(g_sr176_peers[i]));g_sr176_peers[i].used=1;return &g_sr176_peers[i];}
    /* bounded table: replace slot zero rather than allocating */
    mem_zero(&g_sr176_peers[0],sizeof(g_sr176_peers[0]));g_sr176_peers[0].used=1;return &g_sr176_peers[0];
}
static DWORD sr176_synth_virt(SR176_PEERID id);
static DWORD sr176_synth_virt_pm2_body(SR176_PEERID id){
    BYTE hi=(BYTE)(id.lo>>8),lo=(BYTE)id.lo;DWORD probe;
    if(!hi||hi==255)hi=1;if(!lo||lo==255)lo=1;
    for(probe=0;probe<0xFFFEUL;probe++){
        BYTE y=(BYTE)(lo+(BYTE)probe);DWORD ip;SR_PEER_MAP*m;if(!y||y==255)y=1;
        ip=((DWORD)y<<24)|((DWORD)hi<<16)|((DWORD)78<<8)|127UL;
        m=peer_map_by_virtual(ip);if(!m&&!sr176_peer_by_virt(ip,0))return ip;
    }
    return ((DWORD)1<<24)|((DWORD)78<<8)|127UL;
}
static DWORD sr176_synth_virt(SR176_PEERID id){int held=pm2_scope_enter();DWORD result=sr176_synth_virt_pm2_body(id);pm2_scope_leave(held);return result;}

static SR176_PEER* sr176_peer_other_by_virt(const BYTE sid[8],DWORD ip,WORD port,SR176_PEERID id){
    DWORD i;XNADDR local;SR176_PEERID self;
    sr176_local_xna(&local);self=sr176_peer_id(sid,&local);
    for(i=0;i<SR176_MAX_PEERS;i++){
        SR176_PEER*q=&g_sr176_peers[i];
        if(!q->used||!sr176_bytes_equal(q->sid,sid,8)||q->virt_ip!=ip)continue;
        if(port&&q->logical_port&&q->logical_port!=port)continue;
        /* selector193: the local/self SR76 record is not a remote secure-address owner.
           Only two distinct REMOTE peers sharing one virtual address is a collision. */
        if(sr176_peerid_equal(q->peer,self))continue;
        if(!sr176_peerid_equal(q->peer,id))return q;
    }
    return 0;
}
static SR176_PEER* sr176_peer_upsert_frame(const BYTE sid[8],SR176_PEERID id,WORD logical_port);
static SR176_PEER* sr176_peer_upsert_frame_pm2_body(const BYTE sid[8],SR176_PEERID id,WORD logical_port){
    SR176_PEER*p=sr176_peer_by_id(sid,id);int fresh=0;SR176_PEER*owner=0;
    if(!p){p=sr176_peer_alloc();sr176_copy(p->sid,sid,8);p->peer=id;p->virt_ip=sr176_synth_virt(id);fresh=1;}
    else if(p->virt_ip){
        owner=sr176_peer_other_by_virt(sid,p->virt_ip,logical_port,id);
        if(owner){
            DWORD old=p->virt_ip;p->virt_ip=sr176_synth_virt(id);
            {char z[16];append_text("O192 PEER_ID_SPLIT old_virt=");u32hex(z,old);append_text(z);
             append_text(" new_virt=");u32hex(z,p->virt_ip);append_text(z);
             append_text(" src_hi=");u32hex(z,id.hi);append_text(z);append_text(" src_lo=");u32hex(z,id.lo);append_text(z);
             append_text(" owner_hi=");u32hex(z,owner->peer.hi);append_text(z);append_text(" owner_lo=");u32hex(z,owner->peer.lo);append_line(z);}
        }
    }
    p->logical_port=logical_port;p->relay_active=1;
    if(fresh){char z[16];append_text("O192 SR76_SOURCE sid0=");u32hex(z,((DWORD)sid[0])|((DWORD)sid[1]<<8)|((DWORD)sid[2]<<16)|((DWORD)sid[3]<<24));append_text(z);
        append_text(" src_hi=");u32hex(z,id.hi);append_text(z);append_text(" src_lo=");u32hex(z,id.lo);append_text(z);append_text(" virt=");u32hex(z,p->virt_ip);append_line(z);}
    return p;
}
static SR176_PEER* sr176_peer_upsert_frame(const BYTE sid[8],SR176_PEERID id,WORD logical_port){int held=pm2_scope_enter();SR176_PEER* result=sr176_peer_upsert_frame_pm2_body(sid,id,logical_port);pm2_scope_leave(held);return result;}


static SR176_SESSION* sr176_session_find(const BYTE sid[8]){DWORD i;if(!sid)return 0;for(i=0;i<SR176_MAX_SESSIONS;i++)if(g_sr176_sessions[i].used&&sr176_bytes_equal(g_sr176_sessions[i].sid,sid,8))return &g_sr176_sessions[i];return 0;}
static void sr176_session_note(const BYTE sid[8]){
    DWORD i,freei=SR176_MAX_SESSIONS;if(!sid)return;for(i=0;i<SR176_MAX_SESSIONS;i++){
        if(g_sr176_sessions[i].used&&sr176_bytes_equal(g_sr176_sessions[i].sid,sid,8))return;
        if(!g_sr176_sessions[i].used&&freei==SR176_MAX_SESSIONS)freei=i;
    }
    if(freei<SR176_MAX_SESSIONS){g_sr176_sessions[freei].used=1;sr176_copy(g_sr176_sessions[freei].sid,sid,8);}
}

static DWORD sr176_header(BYTE*out,BYTE type,WORD flags,const BYTE sid[8],SR176_PEERID src,SR176_PEERID dst,WORD src_port,WORD dst_port,DWORD payload){
    /* RI3f: the socket/advertised endpoint is 11000, but native gameplay
       addresses its conduit at port 1000. DATA carries the native source port;
       HELLO keeps the transport port for registration. The relay routes DATA
       by session/peer identity. No payload bytes or destination ID change. */
    if(type==SR176_TYPE_DATA && src_port==host_to_net_word(g_rq5_game_port))src_port=host_to_net_word(1000);
    out[0]='S';out[1]='R';out[2]='7';out[3]='6';out[4]=1;out[5]=type;sr176_wr16be(out+6,flags);sr176_copy(out+8,sid,8);
    sr176_wr_peer(out+16,src);sr176_wr_peer(out+24,dst);sr176_wr_port(out+32,src_port);sr176_wr_port(out+34,dst_port);sr176_wr32be(out+36,++g_sr176_seq);sr176_wr16be(out+40,(WORD)payload);out[42]=out[43]=0;return SR176_HEADER_BYTES;
}
static int sr176_frame_valid(const BYTE*p,DWORD n){
    if(!p||n<SR176_HEADER_BYTES)return 0;if(p[0]!='S'||p[1]!='R'||p[2]!='7'||p[3]!='6'||p[4]!=1)return 0;if(sr176_rd16be(p+42)!=0)return 0;return (DWORD)sr176_rd16be(p+40)==n-SR176_HEADER_BYTES;
}

static int sr176_send_hello_on(SOCKET s,const BYTE sid[8]){
    P_sendto psend=(P_sendto)wsproc("sendto");BYTE pkt[SR176_HEADER_BYTES];SOCKADDR_IN to;XNADDR local;SR176_PEERID self;WORD flags=0;INT r;
    if(!psend||s==INVALID_SOCKET||!sid||!sr176_relay_ready())return 0;
    sr176_local_xna(&local);self=sr176_peer_id(sid,&local);if(sr176_host_sid_equal(sid))flags=SR176_FLAG_HOST;
    sr176_header(pkt,SR176_TYPE_HELLO,flags,sid,self,(SR176_PEERID){0,0},g_game_port_net,0,0);
    mem_zero(&to,sizeof(to));to.sin_family=AF_INET;to.sin_addr.s_addr=g_srd_cfg.ip;to.sin_port=g_srd_cfg.port_net;
    r=psend(s,(const char*)pkt,(INT)SR176_HEADER_BYTES,0,&to,sizeof(to));return r==(INT)SR176_HEADER_BYTES;
}
static void sr176_ensure_hello(SOCKET s,const BYTE sid[8],int force){
    SR176_SESSION*ss;DWORD now;sr176_session_note(sid);ss=sr176_session_find(sid);if(!ss)return;now=sr176_tick();
    if(!force){
        if(now && ss->last_hello_tick && (DWORD)(now-ss->last_hello_tick)<15000UL)return;
        if(!now && ss->last_hello_seq && (DWORD)(g_sr176_seq-ss->last_hello_seq)<32UL)return;
    }
    if(sr176_send_hello_on(s,sid)){ss->last_hello_tick=now;ss->last_hello_seq=g_sr176_seq;}
}
/* selector187: once Shadowrun has announced a second remote member on a client,
   move any already-known non-host-session virtual peers onto the SR76 relay.
   This is deliberately late: normal 2-player direct-first behavior is untouched.
   It gives the relay visibility into both remote clients so server-side hub fanout
   can create a real client<->client path while preserving SR76 source identity. */
static void sr187_force_known_client_peers_to_relay(const BYTE *sid_filter);
static void sr187_force_known_client_peers_to_relay_pm2_body(const BYTE *sid_filter){
    DWORD i,n=0; char z[16]; XNADDR local; SR176_PEERID self; DWORD have_self=0;
    if(!sr176_relay_ready())return;
    if(sid_filter){sr176_local_xna(&local);self=sr176_peer_id(sid_filter,&local);have_self=1;}
    for(i=0;i<SR176_MAX_PEERS;i++){
        SR176_PEER*p=&g_sr176_peers[i];
        if(!p->used||!p->virt_ip||!p->logical_port)continue;
        if(sid_filter){
            if(!sr176_bytes_equal(p->sid,sid_filter,8))continue;
            if(have_self&&sr176_peerid_equal(p->peer,self))continue;
        }else if(g_sr176_host_sid_active&&sr176_bytes_equal(p->sid,g_sr176_host_sid,8))continue;
        p->relay_active=1;
        peer_map_set(p->virt_ip,p->logical_port,g_srd_cfg.ip,g_srd_cfg.port_net);
        sr176_ensure_hello(g_game_socket,p->sid,1);
        ++n;
    }
    append_text("O187 FORCE_RELAY peers=");u32hex(z,n);append_text(z);append_text(" sidfilter=");u32hex(z,sid_filter?1UL:0UL);append_line(z);
}
static void sr187_force_known_client_peers_to_relay(const BYTE *sid_filter){int held=pm2_scope_enter();sr187_force_known_client_peers_to_relay_pm2_body(sid_filter);pm2_scope_leave(held);}


static void sr176_hello_all(void){
    DWORD i;if(!sr176_relay_ready())return;for(i=0;i<SR176_MAX_SESSIONS;i++)if(g_sr176_sessions[i].used)sr176_ensure_hello(g_game_socket,g_sr176_sessions[i].sid,1);
}
static void sr176_note_host_sid(const XNKID*id){if(!id)return;g_sr176_host_sid_active=1;sr176_copy(g_sr176_host_sid,id->ab,8);sr176_session_note(id->ab);sr176_hello_all();}
static void sr176_note_session(const XNKID*id){if(!id)return;sr176_session_note(id->ab);sr176_hello_all();}

/* Called after selector175 has selected a virtual address. If the same logical
   peer was first learned from an incoming relay frame, preserve that relay-side
   virtual identity rather than manufacturing a second synthetic peer. */
static int sr178_is_port_only_virt(DWORD ip){
    BYTE*b=(BYTE*)&ip;return b[0]==127&&b[1]==77;
}

/* selector178: a third remote player is announced to an already-relayed client
   through the host's gameplay stream.  That player's XNADDR still contains
   127.0.0.1:1000, but unlike the host there is no direct recvfrom() endpoint
   available to arm selector166's inbound hint.  The legacy fallback therefore
   produced the port-only 127.77.3.232 identity for every such player.

   Promote those remote loopback XNADDRs into unique SR76 identities derived
   from XNKID + abEnet + abOnline, and bind them to the mesh relay.  This is
   what lets client B address client C independently even though both advertise
   logical UDP 1000.  Local/self XNADDRs and direct peers are left unchanged. */
static void sr176_note_xna(const XNADDR*x,const XNKID*id,IN_ADDR*out);
static void sr176_note_xna_pm2_body(const XNADDR*x,const XNKID*id,IN_ADDR*out){
    SR176_PEERID pid;SR176_PEER*p,*owner=0;XNADDR local;SR176_PEERID self;int promote=0,fresh_peer=0;
    if(!x||!id||!out||!is_virtual_peer_ip(out->s_addr))return;
    sr176_session_note(id->ab);pid=sr176_peer_id(id->ab,x);sr176_local_xna(&local);self=sr176_peer_id(id->ab,&local);
    if(x->inaOnline.s_addr==physical_loopback_ip()&&sr178_is_port_only_virt(out->s_addr)&&sr176_relay_ready()){
        if(!sr176_peerid_equal(pid,self))promote=1;
    }
    p=sr176_peer_by_id(id->ab,pid);
    if(!p){
        p=sr176_peer_alloc();sr176_copy(p->sid,id->ab,8);p->peer=pid;fresh_peer=1;
        p->virt_ip=promote?sr176_synth_virt(pid):out->s_addr;p->logical_port=x->wPortOnline;
    }else if(promote&&sr178_is_port_only_virt(p->virt_ip)){
        p->virt_ip=sr176_synth_virt(pid);
    }
    /* selector194: split two remote XNADDR identities before Shadowrun builds
       the conduit.  Selector193 proved that doing this only when the first
       authoritative SR76 DATA frame arrives is too late: the established host
       conduit is already keyed to the shared virtual address.  Keep the older
       remote owner stable and give only the newly discovered remote XNADDR a
       fresh secure address.  The local/self SR76 record is still ignored. */
    if(fresh_peer&&!sr176_peerid_equal(pid,self)&&p->virt_ip){
        owner=sr176_peer_other_by_virt(id->ab,p->virt_ip,x->wPortOnline,pid);
        if(owner){
            DWORD old=p->virt_ip;char z[16];p->virt_ip=sr176_synth_virt(pid);out->s_addr=p->virt_ip;p->relay_active=1;
            peer_map_set(p->virt_ip,x->wPortOnline,g_srd_cfg.ip,g_srd_cfg.port_net);
            append_text("O194 XNA_REMOTE_SPLIT old_virt=");u32hex(z,old);append_text(z);
            append_text(" new_virt=");u32hex(z,p->virt_ip);append_text(z);
            append_text(" peer_hi=");u32hex(z,pid.hi);append_text(z);append_text(" peer_lo=");u32hex(z,pid.lo);append_text(z);
            append_text(" owner_hi=");u32hex(z,owner->peer.hi);append_text(z);append_text(" owner_lo=");u32hex(z,owner->peer.lo);append_line(z);
        }
    }
    if(promote){
        char z[16];out->s_addr=p->virt_ip;p->logical_port=x->wPortOnline;p->relay_active=1;
        peer_map_set(p->virt_ip,x->wPortOnline,g_srd_cfg.ip,g_srd_cfg.port_net);
        append_text("O178 MESH_PEER_DISCOVER virt=");u32hex(z,p->virt_ip);append_text(z);
        append_text(" logical_port=");u32hex(z,(DWORD)x->wPortOnline);append_line(z);
    }else{
        if(p->virt_ip&&p->virt_ip!=out->s_addr){
            DWORD fresh_virt=out->s_addr;SR_PEER_MAP*fresh=peer_map_by_virtual(fresh_virt);out->s_addr=p->virt_ip;
            if(p->relay_active)peer_map_set(p->virt_ip,x->wPortOnline,g_srd_cfg.ip,g_srd_cfg.port_net);
            else if(fresh)peer_map_set(p->virt_ip,x->wPortOnline,fresh->real_ip,fresh->real_port);
        }
        p->logical_port=x->wPortOnline;
    }
    if(g_game_socket!=INVALID_SOCKET)sr176_ensure_hello(g_game_socket,id->ab,0);
}
static void sr176_note_xna(const XNADDR*x,const XNKID*id,IN_ADDR*out){int held=pm2_scope_enter();sr176_note_xna_pm2_body(x,id,out);pm2_scope_leave(held);}


static BYTE* sr176_send_buffer(void*ov){
    DWORD i;if(!ov)return g_sr176_send_sync[(g_sr176_sync_next++)%SR176_SYNC_SLOTS];
    for(i=0;i<SR176_OV_MAX;i++)if(g_sr176_ov[i].used&&g_sr176_ov[i].ov==ov)return g_sr176_send_ov[i];
    for(i=0;i<SR176_OV_MAX;i++)if(!g_sr176_ov[i].used){g_sr176_ov[i].used=1;g_sr176_ov[i].ov=ov;return g_sr176_send_ov[i];}
    i=((DWORD)(ULONG_PTR)ov>>4)%SR176_OV_MAX;g_sr176_ov[i].used=1;g_sr176_ov[i].ov=ov;return g_sr176_send_ov[i];
}
static SR176_OV* sr176_ov_get(void*ov,int create){
    DWORD i,freei=SR176_OV_MAX;if(!ov)return 0;for(i=0;i<SR176_OV_MAX;i++){if(g_sr176_ov[i].used&&g_sr176_ov[i].ov==ov)return &g_sr176_ov[i];if(!g_sr176_ov[i].used&&freei==SR176_OV_MAX)freei=i;}
    if(!create)return 0;if(freei==SR176_OV_MAX)freei=((DWORD)(ULONG_PTR)ov>>4)%SR176_OV_MAX;mem_zero(&g_sr176_ov[freei],sizeof(g_sr176_ov[freei]));g_sr176_ov[freei].used=1;g_sr176_ov[freei].ov=ov;return &g_sr176_ov[freei];
}
static void sr176_ov_clear(void*ov){SR176_OV*c=sr176_ov_get(ov,0);if(c)c->used=0;}

static DWORD sr176_wsabuf_total(void*bufs,DWORD cnt){
    DWORD*w=(DWORD*)bufs,i,t=0;if(!bufs)return 0;for(i=0;i<cnt;i++){DWORD n=w[i*2];if(0xFFFFFFFFUL-t<n)return 0xFFFFFFFFUL;t+=n;}return t;
}
static BYTE sr176_wsabuf_get(void*bufs,DWORD cnt,DWORD idx){
    DWORD*w=(DWORD*)bufs,i;for(i=0;i<cnt;i++){DWORD n=w[i*2];BYTE*p=(BYTE*)(ULONG_PTR)w[i*2+1];if(idx<n)return p?p[idx]:0;idx-=n;}return 0;
}
static void sr176_wsabuf_set(void*bufs,DWORD cnt,DWORD idx,BYTE v){
    DWORD*w=(DWORD*)bufs,i;for(i=0;i<cnt;i++){DWORD n=w[i*2];BYTE*p=(BYTE*)(ULONG_PTR)w[i*2+1];if(idx<n){if(p)p[idx]=v;return;}idx-=n;}
}
static void sr176_wsabuf_copy_out(BYTE*d,void*bufs,DWORD cnt,DWORD bytes){DWORD i;for(i=0;i<bytes;i++)d[i]=sr176_wsabuf_get(bufs,cnt,i);}
static void sr176_wsabuf_strip(void*bufs,DWORD cnt,DWORD payload){DWORD i;for(i=0;i<payload;i++)sr176_wsabuf_set(bufs,cnt,i,sr176_wsabuf_get(bufs,cnt,i+SR176_HEADER_BYTES));}
static void sr176_wsabuf_copy_in(void*bufs,DWORD cnt,const BYTE*s,DWORD bytes){DWORD i;for(i=0;i<bytes;i++)sr176_wsabuf_set(bufs,cnt,i,s?s[i]:0);}

/* Decide after selector175 translation.  This is what keeps direct traffic
   byte-for-byte identical: only a virtual destination that 175 has translated
   to DirectoryIP:DirectoryPort is eligible for SR76 wrapping. */
static SR176_PEER* sr176_relay_target(const void*orig,INT origlen,const void*realto,INT reallen){
    const SOCKADDR_IN*o=(const SOCKADDR_IN*)orig;SR176_PEER*p;if(!orig||origlen<(INT)sizeof(SOCKADDR_IN)||o->sin_family!=AF_INET||!is_virtual_peer_ip(o->sin_addr.s_addr))return 0;
    if(!sr176_is_relay_addr(realto,reallen))return 0;p=sr176_peer_by_virt(o->sin_addr.s_addr,o->sin_port);return p;
}
static INT sr176_send_linear(P_sendto f,SOCKET s,const char*b,INT l,INT fl,const void*realto,INT tolen,SR176_PEER*p){
    BYTE*out;XNADDR local;SR176_PEERID self;DWORD h;INT r;if(!f||!p||l<0||(DWORD)l>SR176_MAX_PACKET-SR176_HEADER_BYTES)return SOCKET_ERROR;
    {int first=!p->relay_active;p->relay_active=1;sr176_ensure_hello(s,p->sid,first);}out=sr176_send_buffer(0);sr176_local_xna(&local);self=sr176_peer_id(p->sid,&local);
    h=sr176_header(out,SR176_TYPE_DATA,0,p->sid,self,p->peer,g_game_port_net,p->logical_port,(DWORD)l);memcpy(out+h,b,(UINT)l);
    r=f(s,(const char*)out,l+(INT)h,fl,realto,tolen);
    if(r>=0){if(!SR_QUIET_HOTTRACE){char z[16];append_text("O176 MESH_SEND bytes=");u32hex(z,(DWORD)l);append_text(z);append_text(" virt=");u32hex(z,p->virt_ip);append_line(z);}return l;}return r;
}
static INT sr176_send_wsa(P_WSASendTo f,SOCKET s,void*bufs,DWORD cnt,DWORD*sent,DWORD flags,const void*realto,INT tolen,void*ov,void*cb,SR176_PEER*p){
    DWORD total,h;BYTE*out;XNADDR local;SR176_PEERID self;DWORD one[2];INT rr;SR176_OV*c;
    if(!f||!p)return SOCKET_ERROR;total=sr176_wsabuf_total(bufs,cnt);if(total==0xFFFFFFFFUL||total>SR176_MAX_PACKET-SR176_HEADER_BYTES)return SOCKET_ERROR;
    {int first=!p->relay_active;p->relay_active=1;sr176_ensure_hello(s,p->sid,first);}out=sr176_send_buffer(ov);sr176_local_xna(&local);self=sr176_peer_id(p->sid,&local);
    h=sr176_header(out,SR176_TYPE_DATA,0,p->sid,self,p->peer,g_game_port_net,p->logical_port,total);sr176_wsabuf_copy_out(out+h,bufs,cnt,total);
    one[0]=h+total;one[1]=(DWORD)(ULONG_PTR)out;if(ov){c=sr176_ov_get(ov,1);c->kind=1;c->payload_len=total;}
    rr=f(s,one,1,sent,flags,realto,tolen,ov,cb);if(rr==0&&sent)*sent=total;
    if((rr==0||ov)&&!SR_QUIET_HOTTRACE){char z[16];append_text("O176 MESH_WSASEND bytes=");u32hex(z,total);append_text(z);append_text(" virt=");u32hex(z,p->virt_ip);append_line(z);}return rr;
}

/* Returns the logical payload byte count. Non-SR76 datagrams are untouched. */
static DWORD sr176_post_linear_ex(char*b,DWORD bytes,void*from,INT*fromlen,DWORD*neutralized){
    BYTE sid[8];SR176_PEERID src;SR176_PEER*p;WORD sp;DWORD payload,i;SOCKADDR_IN*sa=(SOCKADDR_IN*)from;int held;
    if(neutralized)*neutralized=0;
    if(!b||!sr176_frame_valid((const BYTE*)b,bytes))return host_filter_ex(b,bytes,from,fromlen,neutralized);
    if(((BYTE*)b)[5]!=SR176_TYPE_DATA)return 0;
    held=pm2_scope_enter();
    payload=(DWORD)sr176_rd16be((BYTE*)b+40);sr176_copy(sid,(BYTE*)b+8,8);src=sr176_rd_peer((BYTE*)b+16);sp=sr176_rd_port((BYTE*)b+32);dsd2_frame((BYTE*)b);p=sr176_peer_upsert_frame(sid,src,sp);
    if(!peer_map_set(p->virt_ip,sp,g_srd_cfg.ip,g_srd_cfg.port_net)&&g_pm2.enabled){
      pm2_scope_leave(held);if(neutralized)*neutralized=1;mem_zero(b,bytes);return bytes;
    }
    for(i=0;i<payload;i++)((BYTE*)b)[i]=((BYTE*)b)[i+SR176_HEADER_BYTES];
    if(from&&fromlen&&*fromlen>=(INT)sizeof(SOCKADDR_IN)){mem_zero(sa,sizeof(*sa));sa->sin_family=AF_INET;sa->sin_addr.s_addr=p->virt_ip;sa->sin_port=sp;*fromlen=sizeof(*sa);}
    pm2_scope_leave(held);
    return host_filter_ex(b,payload,from,fromlen,neutralized);
}
static DWORD sr176_post_linear(char*b,DWORD bytes,void*from,INT*fromlen){return sr176_post_linear_ex(b,bytes,from,fromlen,0);}
static DWORD sr176_post_wsabufs(void*bufs,DWORD cnt,DWORD bytes,void*from,INT*fromlen);
static DWORD sr176_post_wsabufs_pm2_body(void*bufs,DWORD cnt,DWORD bytes,void*from,INT*fromlen){
    BYTE h[SR176_HEADER_BYTES],sid[8];DWORD i,payload;SR176_PEERID src;SR176_PEER*p;WORD sp;SOCKADDR_IN*sa=(SOCKADDR_IN*)from;
    if(!bufs||bytes<SR176_HEADER_BYTES)return bytes;for(i=0;i<SR176_HEADER_BYTES;i++)h[i]=sr176_wsabuf_get(bufs,cnt,i);if(!sr176_frame_valid(h,bytes))return bytes;if(h[5]!=SR176_TYPE_DATA)return 0;
    payload=(DWORD)sr176_rd16be(h+40);sr176_copy(sid,h+8,8);src=sr176_rd_peer(h+16);sp=sr176_rd_port(h+32);dsd2_frame(h);p=sr176_peer_upsert_frame(sid,src,sp);
    if(!peer_map_set(p->virt_ip,sp,g_srd_cfg.ip,g_srd_cfg.port_net)&&g_pm2.enabled){sr176_wsabuf_copy_in(bufs,cnt,0,bytes);return bytes;}sr176_wsabuf_strip(bufs,cnt,payload);
    if(from&&fromlen&&*fromlen>=(INT)sizeof(SOCKADDR_IN)){mem_zero(sa,sizeof(*sa));sa->sin_family=AF_INET;sa->sin_addr.s_addr=p->virt_ip;sa->sin_port=sp;*fromlen=sizeof(*sa);}
    if(!SR_QUIET_HOTTRACE){char z[16];append_text("O176 MESH_WSARECV bytes=");u32hex(z,payload);append_text(z);append_text(" virt=");u32hex(z,p->virt_ip);append_line(z);}return payload;
}
static DWORD sr176_post_wsabufs(void*bufs,DWORD cnt,DWORD bytes,void*from,INT*fromlen){int held=pm2_scope_enter();DWORD result=sr176_post_wsabufs_pm2_body(bufs,cnt,bytes,from,fromlen);pm2_scope_leave(held);return result;}

