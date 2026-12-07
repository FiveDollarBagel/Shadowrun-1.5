/* Host-side join admission. No password/plaintext verifier in directory metadata.
   RHP1 control packets run over the same direct/relay paths as game traffic.
   Every HOST1 client authenticates before native join, including open matches,
   so changing Open -> Protected can retain existing authenticated members. */
#include "host1_crypto.inc"
#define HOST_WIRE_SIZE 112UL
#define HOST_MAGIC 0x31504852UL
#define HOST_GRANTS 32
static BYTE g_host_key[32],g_host_sid[8];
static DWORD g_host_generation=1,g_host_sid_valid,g_host_lock;
typedef struct {DWORD used,ip;WORD port;DWORD tick,send_tick,generation,authorized,joined;BYTE nonce[16],challenge[32],rule_key[32];DWORD rule_key_valid,rule_reply,rules_capable;XUID xuid;} HOST_GRANT;
static HOST_GRANT g_host_grants[HOST_GRANTS];
static XUID g_host_legacy[HOST_GRANTS];
static struct {DWORD state,start,last,owner,generation;SOCKADDR_IN target;BYTE sid[8],nonce[16],challenge[32],key[32];XUID xuid;DWORD force_password;} g_host_client;
static void host_lock(void){while(__sync_lock_test_and_set(&g_host_lock,1)){} }
static void host_unlock(void){__sync_lock_release(&g_host_lock);}
static DWORD host_now(void){return pGetTickCount?pGetTickCount():sr176_tick();}
static int host_is_owner(void){return g_online_host_active!=0&&!g_dedicated_advert_active;}
static void host_packet(BYTE*p,DWORD op,const BYTE*sid,const BYTE*nonce,const BYTE*challenge,XUID xuid,DWORD generation,DWORD protected_mode){
 mem_zero(p,HOST_WIRE_SIZE);wr32le(p,HOST_MAGIC);p[4]=1;p[5]=(BYTE)op;memcpy(p+8,sid,8);memcpy(p+16,nonce,16);if(challenge)memcpy(p+32,challenge,32);wr64le(p+96,xuid);wr32le(p+104,generation);wr32le(p+108,protected_mode);
}
static void host_proof(const BYTE *key,const BYTE*p,BYTE*out){BYTE m[72];memcpy(m,p+8,56);memcpy(m+56,p+96,16);host_hmac(key,m,sizeof(m),out);host_wipe(m,sizeof(m));}
#include "admission_client_a2.inc"
#include "dedicated_guest_room.inc"
static void host_send(const BYTE*p,const SOCKADDR_IN*to){if(g_game_socket!=INVALID_SOCKET)XSocketSendTo(g_game_socket,(const char*)p,HOST_WIRE_SIZE,0,to,sizeof(*to));}
/* The retail GameManager supplies this eight-byte KID to XNetXnAddrToInAddr.
 * A joining player's concurrent flags-5 XSession has its own, unrelated KID.
 * Only read fixed globals on the movement/audio-independent gameplay paths. */
static int rules_native_guest_room(DWORD lo,DWORD hi){
    DWORD b=g_fov_base,m=b+0x153e520;
    if(!b||!(lo|hi)||g_online_host_active||g_dedicated_advert_active||
       pbw1_byte(b+0x1542c0c)||pbw1_word(m)!=b+0xb3b784||
       pbw1_word(m+0x68)!=7||pbw1_byte(m+0xaf8)||!pbw1_word(m+0xe28)||
       pbw1_byte(m+0xadc)||pbw1_byte(m+0xadd))return 0;
    return rd32le((const BYTE*)(m+0xade))==lo&&rd32le((const BYTE*)(m+0xae2))==hi;
}
#include "score_client.inc"
static void rules_offer(HOST_GRANT*,BYTE*);
static void host_reply(HOST_GRANT*g,DWORD op,const SOCKADDR_IN*to){BYTE p[HOST_WIRE_SIZE];host_packet(p,op,g_host_sid,g->nonce,g->challenge,g->xuid,g->generation,g_host_protected);if(op==4)rules_offer(g,p);host_send(p,to);host_wipe(p,sizeof(p));}
static __declspec(noinline) void host_session_reset(void){host_lock();rules_epoch_end();pbw2_store(&g_pbw2_epoch,0);g_host_sid_valid=0;host_wipe(g_host_grants,sizeof(g_host_grants));host_wipe(g_host_legacy,sizeof(g_host_legacy));host_unlock();}
static __declspec(noinline) void host_session_start(const BYTE *sid){host_lock();if(!g_host_sid_valid||!host_equal(sid,g_host_sid,8)){host_wipe(g_host_grants,sizeof(g_host_grants));host_wipe(g_host_legacy,sizeof(g_host_legacy));memcpy(g_host_sid,sid,8);g_host_sid_valid=1;pbw2_session_start();rules_epoch_start();host_key(g_host_protected?g_host_password:L"",g_host_key);}host_unlock();}
static __declspec(noinline) int host_apply(int locked,const unsigned short *pass,int edit,DWORD epoch,DWORD bits){BYTE key[32],test[16];DWORD i;
 if(locked&&(!pass||!pass[0]))return 0;if(!host_key(locked?pass:L"",key)||!host_random(test,sizeof(test))){host_wipe(key,32);return 0;}
 host_lock();if(locked){for(i=0;i<HOST_GRANTS;i++)if(g_host_legacy[i]){host_unlock();host_wipe(key,32);host_wipe(test,sizeof(test));return -1;}}
 if(rules_ready){
  int allowed=rules_commit_locked(edit,epoch,bits);
  if(allowed!=1){host_unlock();host_wipe(key,32);host_wipe(test,sizeof(test));return allowed;}
 }
 g_host_protected=locked!=0;host_password_copy(g_host_password,locked?pass:L"");memcpy(g_host_key,key,32);g_host_generation++;if(!g_host_generation)g_host_generation=1;
 /* Only confirmed native members keep admission across password changes. */
 for(i=0;i<HOST_GRANTS;i++)if(g_host_grants[i].used&&!g_host_grants[i].joined)host_wipe(&g_host_grants[i],sizeof(HOST_GRANT));
 host_unlock();host_wipe(key,32);host_wipe(test,sizeof(test));
 for(i=0;i<SR_MAX_SESSIONS;i++)if(g_session_slots[i].active&&srd_is_live_match(&g_session_slots[i]))srd_register_session(&g_session_slots[i],"host-options");
 m109_atomic_line(locked?"HOST1 applied: password protected":"HOST1 applied: open");return 1;
}
static SRD_MATCH *host_match_ids(DWORD lo,DWORD hi){DWORD i;for(i=0;i<g_srd_match_count;i++)if(g_srd_matches[i].owner_tag==hi&&rd32le(g_srd_matches[i].info+4)==lo)return &g_srd_matches[i];return 0;}
static SRD_MATCH *host_gateway_match(DWORD o){return host_match_ids(host_read(o,0xa0),host_read(o,0xa4));}
static void host_browser_flags(DWORD row){SRD_MATCH*m=host_match_ids(host_read(row,0),host_read(row,4));BYTE*p=(BYTE*)(ULONG_PTR)(row+0x144);*p&=0xef;if(m&&(m->flags&HOST_DIR_PASSWORD))*p|=0x10;}
static HOST_GRANT *host_grant_find(const SOCKADDR_IN*a){DWORD i;for(i=0;i<HOST_GRANTS;i++)if(g_host_grants[i].used&&g_host_grants[i].ip==a->sin_addr.s_addr&&g_host_grants[i].port==a->sin_port)return &g_host_grants[i];
 for(i=0;i<HOST_GRANTS;i++)if(g_host_grants[i].used&&g_host_grants[i].authorized){
  HOST_GRANT*g=&g_host_grants[i];XNADDR x;DWORD tag=(DWORD)g->xuid,j;SR176_PEERID id;SR176_PEER*p;
  mem_zero(&x,sizeof(x));x.abEnet[0]=2;x.abEnet[1]=(BYTE)tag;x.abEnet[2]=(BYTE)(tag>>8);x.abEnet[3]=(BYTE)(tag>>16);x.abEnet[4]=(BYTE)(tag>>24);x.abEnet[5]=1;
  for(j=0;j<20;j++)x.abOnline[j]=(BYTE)(0x80+j+(tag&31));id=sr176_peer_id(g_host_sid,&x);p=sr176_peer_by_id(g_host_sid,id);
  if(p&&p->virt_ip==a->sin_addr.s_addr&&p->logical_port==a->sin_port)return g;
 }
 return 0;}
static HOST_GRANT *host_grant_new(const SOCKADDR_IN*a,DWORD now){DWORD i;for(i=0;i<HOST_GRANTS;i++)if(!g_host_grants[i].used||(!g_host_grants[i].joined&&now-g_host_grants[i].tick>10000)){
 HOST_GRANT*g=&g_host_grants[i];host_wipe(g,sizeof(*g));g->used=1;g->ip=a->sin_addr.s_addr;g->port=a->sin_port;g->tick=now;return g;}return 0;}
/* Never expose a successful zero-byte receive to retail networking.  HOST8
   proved that Shadowrun's packet bit-reader can be called on a successful
   receive even when the logical byte count is zero, leaving its backing
   pointer null.  HOST9 therefore converts HOST/RHP1 control packets and
   denied pre-auth traffic into a nonzero all-zero type-0 tombstone.  Retail
   already ignores type-0 control datagrams (including the preserved STUN
   path), while the original sensitive bytes never reach the engine. */
#include "private_rules_sync.inc"
static int host_stun_passthrough(const BYTE*p,DWORD n){
 return p&&n>=20&&p[0]==0x01&&p[1]==0x01&&p[4]==0x21&&p[5]==0x12&&p[6]==0xA4&&p[7]==0x42&&stun_txid_equal(p+8);
}
static DWORD host_neutralize(BYTE*p,DWORD n){if(p&&n)mem_zero(p,n);return n;}
static DWORD host_filter(char*buf,DWORD n,void*from,INT*fromlen){BYTE*p=(BYTE*)buf;SOCKADDR_IN*a=(SOCKADDR_IN*)from;DWORD now=host_now(),op,ret=n;HOST_GRANT*g;BYTE proof[32];
 if(!p||!n)return n;
 if(!from||!fromlen||*fromlen<(INT)sizeof(*a)||a->sin_family!=AF_INET)return host_is_owner()&&g_host_protected?host_neutralize(p,n):n;
 /* Keep STUN on the pre-HOST receive semantics.  Do not process it here; the
    established srd_punch_handle_bytes() path below the linearizer does so. */
 if(host_stun_passthrough(p,n))return n;
 host_lock();
 if(n>=4&&rd32le(p)==HOST_MAGIC){
  ret=0;if(n!=HOST_WIRE_SIZE||p[4]!=1||p[6]||p[7])goto done;op=p[5];
  if(op==6||op==7){rules_receive(p,a,now);goto done;}
  if(host_is_owner()&&g_host_sid_valid&&host_equal(p+8,g_host_sid,8)&&(op==1||op==3)){
   g=host_grant_find(a);
   if(op==1){
    if(g&&g->joined&&g->authorized&&host_equal(p+16,g->nonce,16)&&rd64le(p+96)==g->xuid){host_reply(g,4,a);goto done;}
    if(g&&now-g->send_tick<250)goto done;
    if(!g)g=host_grant_new(a,now);if(!g)goto done;
    if(!host_equal(p+16,g->nonce,16)||g->generation!=g_host_generation||now-g->tick>10000){
     /* Do not let an unauthenticated HELLO evict a live member. */
     if(g->joined)goto done;
     g->authorized=0;g->rule_key_valid=0;g->rules_capable=(rd32le(p+64)==RULE_TAG);g->generation=g_host_generation;g->xuid=rd64le(p+96);memcpy(g->nonce,p+16,16);g->tick=now;
     if(!host_random(g->challenge,32)){host_wipe(g,sizeof(*g));goto done;}
    }
    g->send_tick=now;host_reply(g,2,a);
   }else if(g&&!g->joined&&g->generation==g_host_generation&&now-g->tick<=10000&&host_equal(g->nonce,p+16,16)&&host_equal(g->challenge,p+32,32)&&rd64le(p+96)==g->xuid&&rd32le(p+104)==g->generation&&rd32le(p+108)==g_host_protected){
    host_proof(g_host_key,p,proof);
    if(host_equal(proof,p+64,32)&&(!rules_owner_bits||g->rules_capable)){g->authorized=1;g->tick=now;host_reply(g,4,a);m109_atomic_line("HOST1 password admission accepted");}
    else{host_reply(g,5,a);g->authorized=0;m109_atomic_line("HOST1 password admission rejected");}
    host_wipe(proof,32);
   }
  }else if(g_host_client.state&&host_equal(p+8,g_host_client.sid,8)&&host_equal(p+16,g_host_client.nonce,16)&&rd64le(p+96)==g_host_client.xuid){
   /* Check both the selected direct endpoint and its translated relay identity. */
   SOCKADDR_IN translated=g_host_client.target;SR_PEER_MAP*pm;int source_ok=0;
   /* A2b: checking an inbound source must not simulate an outbound send.
      The old translator advanced the fallback counter before this received
      direct packet reached translate_inbound_sockaddr. */
   pm=peer_map_by_virtual(g_host_client.target.sin_addr.s_addr);
   if(pm){translated.sin_addr.s_addr=pm->route_ip;translated.sin_port=pm->route_port;cn_lan_out(g_host_client.target.sin_addr.s_addr,&translated);}
   const SOCKADDR_IN*t=&translated;
   /* HOST10: after direct-first falls back to SR76 relay, the selected host
      keeps the same virtual IP but its inbound logical port is normalized to
      the local game port (normally 1000).  The HOST9 source check compared it
      only with the directory-advertised public/NAT port, so valid CHALLENGE /
      ACCEPT packets were neutralized and the gateway stayed at "Checking".
      Accept either endpoint view of the same already-selected virtual peer,
      while still requiring exact SID + nonce + XUID above. */
   if(a->sin_addr.s_addr==g_host_client.target.sin_addr.s_addr&&
      (a->sin_port==g_host_client.target.sin_port||(pm&&a->sin_port==pm->virt_port)))source_ok=1;
   if(a->sin_addr.s_addr==t->sin_addr.s_addr&&a->sin_port==t->sin_port)source_ok=1;
   if(!source_ok)goto done;
   if(op==2&&(g_host_client.state==1||g_host_client.state==2)){
    DWORD mode=rd32le(p+108);if((g_a2_target&&mode!=2)||(!g_a2_target&&mode>1))goto done;
    if(g_a2_target&&(!host_equal(g_host_client.challenge,p+32,32)||g_host_client.generation!=rd32le(p+104)))g_a2_proof_ready=0;
    memcpy(g_host_client.challenge,p+32,32);g_host_client.generation=rd32le(p+104);g_host_client.force_password=rd32le(p+108);
    if(!g_host_client.force_password)host_key(L"",g_host_client.key);
    g_host_client.state=2;g_host_client.last=now-600;m109_atomic_line("HOST10 client challenge accepted");
   }else if((op==4||op==5)&&g_host_client.state==2&&host_equal(p+32,g_host_client.challenge,32)&&rd32le(p+104)==g_host_client.generation){if(op==4){score_offer(p);rules_accept_offer(p);}g_host_client.state=op==4?(rules_peer.paired?6:3):4;m109_atomic_line(g_a2_target?(op==4?"A2 client dedicated admission accepted":"A2 client dedicated admission rejected"):(op==4?"HOST10 client admission accepted":"HOST10 client admission rejected"));}
  }
  goto done;
 }
 if(host_is_owner()&&g_host_protected){
  /* Leave the existing NAT control path available. It cannot admit a player. */
  if(n==SRP_PACKET_BYTES&&rd32le(p)==SRP_MAGIC&&rd32le(p+4)==SRP_VERSION)goto done;
  g=host_grant_find(a);
  if(!g||!g->authorized||(!g->joined&&now-g->tick>10000))ret=0;
 }
 done:host_unlock();if(!ret&&n)return host_neutralize(p,n);return ret;
}
static __declspec(noinline) int host_admit_members(DWORD count,const XUID*xuids){DWORD i,j,k,now=host_now();HOST_GRANT*approved[HOST_GRANTS];if(!host_is_owner())return 1;
 if(count>HOST_GRANTS||(count&&!xuids))return 0;
 host_lock();
 /* Validate the entire batch and expiry before confirming any native member. */
 for(i=0;i<count;i++){approved[i]=0;for(j=0;j<HOST_GRANTS;j++){
  HOST_GRANT*g=&g_host_grants[j];
  if(g->used&&g->authorized&&g->xuid==xuids[i]&&(g->joined||now-g->tick<=10000)){approved[i]=g;break;}
 }if((!approved[i]&&g_host_protected)||(rules_owner_bits&&(!approved[i]||!approved[i]->rule_key_valid))){host_unlock();return 0;}}
 for(i=0;i<count;i++)if(approved[i])approved[i]->joined=1;else{
  /* A legacy open-match player must not be disconnected by enabling a password. */
  k=HOST_GRANTS;for(j=0;j<HOST_GRANTS;j++){if(g_host_legacy[j]==xuids[i]){k=j;break;}if(!g_host_legacy[j])k=j;}
  if(k<HOST_GRANTS)g_host_legacy[k]=xuids[i];
 }
 host_unlock();return 1;
}
static __declspec(noinline) void host_forget_members(DWORD count,const XUID*xuids){DWORD i,j;if(!xuids||!host_is_owner())return;host_lock();for(i=0;i<count;i++)for(j=0;j<HOST_GRANTS;j++){
 if(g_host_grants[j].used&&g_host_grants[j].xuid==xuids[i])host_wipe(&g_host_grants[j],sizeof(HOST_GRANT));
 if(g_host_legacy[j]==xuids[i])g_host_legacy[j]=0;
}host_unlock();}
static void host_client_cancel(void){host_lock();host_wipe(&g_host_client,sizeof(g_host_client));g_a2_target=0;g_a2_proof_ready=0;host_unlock();}
static __declspec(noinline) int host_client_begin(DWORD owner,SRD_MATCH*m,const unsigned short*password){IN_ADDR vip;BYTE key[32],nonce[16];XUID uid=0;
 if(!host_key(password,key)||!host_random(nonce,16)){host_wipe(key,32);return 0;}
 if(XUserGetXUID(0,&uid)!=0){host_wipe(key,32);return 0;}
 host_client_cancel();host_lock();dedicated_guest_select(m);host_unlock();
 if(XNetXnAddrToInAddr((XNADDR*)(m->info+8),(XNKID*)m->info,&vip)!=0){host_wipe(key,32);return 0;}
 host_lock();score_clear();rules_unpair();g_host_client.state=1;g_host_client.start=host_now();g_host_client.last=g_host_client.start-600;g_host_client.owner=owner;g_host_client.xuid=uid;g_a2_target=(m->flags&0x10000000UL)!=0;
 memcpy(g_host_client.key,key,32);memcpy(g_host_client.nonce,nonce,16);memcpy(g_host_client.sid,m->info,8);g_host_client.target.sin_family=AF_INET;g_host_client.target.sin_addr=vip;g_host_client.target.sin_port=((XNADDR*)(m->info+8))->wPortOnline;host_unlock();
 /* HOST13: accelerate only the HOST1 pre-auth path. Keep selector174's global
    12-send direct-first policy unchanged for every other join. A HOST1 player
    host gets one immediate direct HELLO and one 500ms retry; if neither gets
    any direct reply, the second send reaches the existing relay threshold.
    Any inbound direct packet still sets g_auto_relay_inbound_seen first and
    preserves the direct route. */
 if(!loc_is_dedicated(m)&&g_auto_relay_available&&g_auto_relay_candidate&&!g_auto_relay_fallback&&
    vip.s_addr==g_auto_relay_virt_ip&&auto_relay_kid_equal((XNKID*)m->info)){
  g_auto_relay_send_count=AUTO_RELAY_SEND_THRESHOLD-2;
  m109_atomic_line("HOST13 fast player-host relay probe armed");
 }
 if(g_a2_target)m109_atomic_line("A2b dedicated admission uses normal direct-first retries");
 host_wipe(key,32);host_wipe(nonce,16);return 1;
}
static DWORD g_host_gate_owner,g_host_gate_forced,g_host_gate_lo,g_host_gate_hi;
/* HOST45: UI-only status target. Keep HOST39 admission/network state untouched and
   redirect only its human-readable gateway messages away from retail txt_MOTD1. */
static DWORD g_host45_status_line;
/* HOST46: the retail CannotFindMsg timeline hides this control again on later
   frames. Keep a UI-only shadow of the current HOST39 status string and
   re-apply it after the retail frame update. This does not participate in
   admission, routing, socket selection, retries, or join state. */
static const unsigned short *g_host46_status_text;
static DWORD host45_status_handle(DWORD o){
 if(o&&!g_host45_status_line)g_host45_status_line=host_bind(o,L"CannotFindMsg");
 return g_host45_status_line;
}
/* HF2: status is rendered using the live HD atlas; original XUI is fallback. */
static int hf2_status_active(DWORD o){return o&&o==g_host_gate_owner&&g_host46_status_text&&g_host46_status_text[0];}
static void host46_status_apply(DWORD o){DWORD h=host45_status_handle(o);
 if(!h)return;
 if(g_host46_status_text&&g_host46_status_text[0]){host_text(h,g_host46_status_text);host_visible(h,1);}else host_visible(h,0);
}
static void host45_status_set(DWORD o,const unsigned short *text){
 DWORD h;g_host46_status_text=(text&&text[0])?text:0;
 h=host45_status_handle(o);
 if(h&&g_host46_status_text){host_text(h,g_host46_status_text);hf3_status_prime(o,h);}
 host46_status_apply(o);
}
static void host_gateway_identity(DWORD o){DWORD lo=host_read(o,0xa0),hi=host_read(o,0xa4);if(g_host_gate_owner!=o||g_host_gate_lo!=lo||g_host_gate_hi!=hi){host_client_cancel();g_host_gate_owner=o;g_host_gate_lo=lo;g_host_gate_hi=hi;g_host_gate_forced=0;g_host45_status_line=0;g_host46_status_text=0;host_edit_text(host_read(o,0x6c),L"");{DWORD h=host45_status_handle(o);if(h)host_visible(h,0);host21_lobby_log("HOST46 STATUS_LINE owner/line/shared/password",o,h,host_read(o,0x70),host_read(o,0x6c));}}}
static __declspec(noinline) int host_gateway_press(DWORD o,DWORD s,DWORD e,DWORD h){SRD_MATCH*m=host_gateway_match(o);const unsigned short*pass;
 host_gateway_identity(o);
 if(s==host_read(o,0xc)){host_client_cancel();g_host_gate_forced=0;host45_status_set(o,L"");return 0;}
 if(!m||(!(m->flags&0x10000000UL)&&(loc_is_dedicated(m)||!(m->flags&0x20000000UL))))return 0;
 if(s!=host_read(o,0x94))return 0;
 if(h)*(DWORD*)(ULONG_PTR)h=1;
 if(g_host_client.state==1||g_host_client.state==2||g_host_client.state==6)return 1;
 pass=host_edit_read(host_read(o,0x6c));
 if(((m->flags&HOST_DIR_PASSWORD)||g_host_gate_forced)&&!pass[0]){host45_status_set(o,L"Enter the match password, then choose Connect.");return 1;}
 if(host_client_begin(o,m,pass))host45_status_set(o,L"Checking match access...");
 else host45_status_set(o,L"Could not start the connection. Please try again.");return 1;
}
static __declspec(noinline) void host_gateway_tick(DWORD o){SRD_MATCH*m=host_gateway_match(o);DWORD state,now=host_now(),handled=0;BYTE p[HOST_WIRE_SIZE];SOCKADDR_IN target;
 if(!m||(!(m->flags&0x10000000UL)&&(loc_is_dedicated(m)||!(m->flags&0x20000000UL))))return;
 host_gateway_identity(o);
 /* Retail sets this page from a browser record after its init notification. */
 host_visible(host_read(o,0x68),((m->flags&HOST_DIR_PASSWORD)!=0)||g_host_gate_forced);
 host_visible(host_read(o,0x6c),((m->flags&HOST_DIR_PASSWORD)!=0)||g_host_gate_forced);
 host_visible(host_read(o,0x70),1);
 /* Retail just ran its timeline and may have hidden CannotFindMsg again.
    Reassert only the presentation state before any HOST39 early-return path. */
 host46_status_apply(o);rules_poll();
 host_lock();state=g_host_client.state;
 if(g_host_client.owner!=o){host_unlock();return;}
 if((state==1||state==2||state==6)&&now-g_host_client.start>(g_a2_target?30000UL:12000UL)){g_host_client.state=5;state=5;}
 if((state==1||state==2)&&now-g_host_client.last>=500){
  host_packet(p,state==1?1:3,g_host_client.sid,g_host_client.nonce,g_host_client.challenge,g_host_client.xuid,g_host_client.generation,g_host_client.force_password);
  if(state==1&&g_a2_target)wr32le(p+64,SCORE_TAG);
  if(state==1&&rules_ready&&!g_a2_target)wr32le(p+64,RULE_TAG);
  if(state==2){
   if(g_a2_target){
    if(!g_a2_proof_ready){host_unlock();if(!a2_proof_begin(p)){host_lock();if(a2_same_request(p))g_host_client.state=4;host_unlock();}host_wipe(p,sizeof(p));return;}
    memcpy(p+64,g_host_client.key,32);
   }else host_proof(g_host_client.key,p,p+64);
  }target=g_host_client.target;g_host_client.last=now;host_unlock();host_send(p,&target);host_wipe(p,sizeof(p));return;
 }
 host_unlock();
 if(state==3){
  /* Authentication is complete before the original engine join starts. Keep
     the gateway's local advertised-password comparison disabled for RE peers. */
  host_lock();
  rules_launch_locked();
  host_unlock();
  host45_status_set(o,L"");host_client_cancel();*(BYTE*)(ULONG_PTR)(o+0x1f9)=0;
  ((HOST_EVENT3)(ULONG_PTR)(g_fov_base+0x5bee0))(o,host_read(o,0x94),0,(DWORD)(ULONG_PTR)&handled);
 }else if(state==4||state==5){DWORD was_auth=g_a2_target;host_lock();rules_unpair();score_clear();host_unlock();g_host_gate_forced=was_auth?0:1;host_client_cancel();host45_status_set(o,was_auth?L"Could not verify match access. Restart the game from the launcher and try again.":state==4?L"Incorrect password. Try again, or go Back to Server Browser.":L"Host did not respond. Refresh Server Browser and try again.");}
}
