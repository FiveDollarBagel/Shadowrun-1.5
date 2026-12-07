/* RG3 assigned-roster test: native manual Ready confirmed by Operator
 * against RG1 ffffa76b capture. Five seconds continuously all-ready, then
 * original native loading/start checks plus final-boundary recheck.
 * One match per process; public A2d and normal clients are unchanged.
 */
typedef struct {DWORD state,valid,present,ready,teams,peer[16],lo[16],hi[16],slot[16];} RG2_SNAPSHOT;
typedef struct {DWORD peer,lo,hi,seen_unready;} RG2_MEMBER;
static DWORD g_rg2_base,g_rg2_installed,g_rg2_attempted,g_rg2_cont,g_rg2_fail;
static DWORD g_rg2_state,g_rg2_counting,g_rg2_since,g_rg2_remaining,g_rg2_launched,g_rg2_reason;
static DWORD g_rg2_logs,g_rg2_last_tick,g_rg2_last_mask=0xffffffffUL,g_rg2_last_reason=0xffffffffUL;
static RG2_MEMBER g_rg2_members[16];
static DWORD g_rg2_ready_cont,g_rg2_unready_events;
static void rg2_stop(void){
 typedef void(STDCALL*EXIT)(DWORD);HMODULE k=find_module("kernel32.dll");
 EXIT quit=k&&pGetProcAddress?(EXIT)pGetProcAddress(k,"ExitProcess"):0;
 m109_atomic_line("RG4 FATAL ranked gate unavailable; stopping temporary process");
 if(quit)quit(0xE602);__asm__ __volatile__("int $0x29"::"c"(7));
}
static DWORD CDECL rg2_read(DWORD owner,RG2_SNAPSHOT*out){
 DWORD s,node,end,n=0,j,k,user,slot,pnode,pend,pn,peer,matches,matched;
 DWORD users[16],peers[32],mask=0,idx;
 ULONGLONG uid;
 mem_zero(out,sizeof(*out));
 if(!g_rg3_count||!g_rg2_base||!ri3k_readable(owner,0xe2c))return 0;
 s=ri3l_state(owner);if(!s)return 0;
 node=ri3k_u32(s+0x5c);end=s+0x68;
 while(node!=end){
  if(n==16||!ri3k_readable(node,0x5c))return 0;
  for(j=0;j<n;j++)if(users[j]==node)return 0;users[n++]=node;
  user=ri3k_u32(node+0x50);
  if(!ri3k_readable(user,0x190)||ri3k_u32(user)!=g_rg2_base+0xb3e2d8)return 0;
  uid=((ULONGLONG)ri3k_u32(user+0xa4)<<32)|ri3k_u32(user+0xa0);
  if(!ri3_allowed_uid(uid)||!ri3l_equal(node+0x48,(DWORD)uid,(DWORD)(uid>>32)))return 0;
  idx=rg3_uid_index(uid);if(idx>=g_rg3_count)return 0;if(mask&(1UL<<idx))return 0;
  slot=ri3k_u32(user+0xec);if(slot>=32)return 0;
  pnode=ri3k_u32(s+0x18c);pend=s+0x194;pn=matches=matched=0;
  while(pnode!=pend){
   if(pn==32||!ri3k_readable(pnode,0xc0))return 0;
   for(k=0;k<pn;k++)if(peers[k]==pnode)return 0;peers[pn++]=pnode;
   peer=ri3k_u32(pnode+0xb8);
   if(!ri3k_readable(peer,0xb30)||ri3k_u32(peer)!=g_rg2_base+0xb3e5e0)return 0;
   if(ri3k_u32(peer+0xdc)==slot){matches++;matched=peer;}
   pnode=ri3k_u32(pnode+0xbc);
  }
  if(matches!=1||*(BYTE*)(ULONG_PTR)(matched+0x1b0))return 0;
  out->peer[idx]=matched;out->lo[idx]=ri3k_u32(matched+0x90);out->hi[idx]=ri3k_u32(matched+0x94);
  if(!(out->lo[idx]|out->hi[idx]))return 0;
  out->slot[idx]=slot;
  mask|=1UL<<idx;
  if(ri3k_u32(user+0x18c)==g_rg3_team[idx])out->teams|=1UL<<idx;
  if(ri3k_u32(matched+0xb28)&1)out->ready|=1UL<<idx;
  node=ri3k_u32(node+0x54);
 }
 if(n!=ri3k_u32(s+0xc8))return 0;
 for(j=0;j<g_rg3_count;j++)if(mask&(1UL<<j))
  for(k=0;k<j;k++)if((mask&(1UL<<k))&&(out->slot[j]==out->slot[k]||
    (out->lo[j]==out->lo[k]&&out->hi[j]==out->hi[k])))return 0;
 out->state=s;out->present=mask;out->valid=1;return 1;
}

/* This tracks a fresh unready observation for a specific native player slot
 * and connection. Observing the roster alone never authorizes a map start. */
static void rg2_observe_members(const RG2_SNAPSHOT*s){
 DWORD i,bit,mask=s->present; RG2_MEMBER*m;
 if(g_rg2_state!=s->state){mem_zero(g_rg2_members,sizeof(g_rg2_members));g_rg2_state=s->state;g_rg2_counting=0;}
 for(i=0;i<g_rg3_count;i++){
  m=&g_rg2_members[i];bit=1UL<<i;
  if(!(mask&bit)){mem_zero(m,sizeof(*m));continue;}
  if(m->peer!=s->peer[i]||m->lo!=s->lo[i]||m->hi!=s->hi[i]){
   m->peer=s->peer[i];m->lo=s->lo[i];m->hi=s->hi[i];m->seen_unready=0;g_rg2_counting=0;
  }
  if(!(s->ready&bit))m->seen_unready=1;
 }
}

/* reason 0 invalid; 1 missing; 2 needs unready observation this connection;
 * 3 unready; 4 native loading; 5 countdown; 6 released; 7 start committed; 8 assigned-team mismatch.
 * This policy never changes native player/ready/reservation/stat fields.
 */
static DWORD CDECL rg2_policy(const RG2_SNAPSHOT*s,DWORD native_ready,DWORD now){
 DWORD i,required=(1UL<<g_rg3_count)-1,mask=s->present;
 g_rg2_remaining=0;
 if(g_rg2_launched){g_rg2_counting=0;g_rg2_reason=7;return 0;}
 if(!g_rg3_count||!s->valid){
  mem_zero(g_rg2_members,sizeof(g_rg2_members));g_rg2_state=0;g_rg2_reason=0;goto wait;
 }
 rg2_observe_members(s);
 if(mask!=required){g_rg2_reason=1;goto wait;}
 for(i=0;i<g_rg3_count;i++)if(!g_rg2_members[i].seen_unready){g_rg2_reason=2;goto wait;}
 if(s->teams!=required){g_rg2_reason=8;goto wait;}
 if(s->ready!=required){g_rg2_reason=3;goto wait;}
 if(!native_ready){g_rg2_reason=4;goto wait;}
 if(!g_rg2_counting){g_rg2_counting=1;g_rg2_since=now;}
 if(now-g_rg2_since<5000){g_rg2_remaining=5000-(now-g_rg2_since);g_rg2_reason=5;return 0;}
 g_rg2_reason=6;return 1;
wait:
 g_rg2_counting=0;g_rg2_since=0;return 0;
}
static DWORD rg2_native_ready(DWORD owner){
 typedef BYTE(__attribute__((thiscall))*READY)(void*);
 return ((READY)(ULONG_PTR)(g_rg2_base+0x285eb0))((void*)(ULONG_PTR)owner)?1:0;
}
static void rg2_countdown(DWORD owner,DWORD active,DWORD ms){
 typedef void(__attribute__((thiscall))*COUNTDOWN)(void*,int,float);
 ((COUNTDOWN)(ULONG_PTR)(g_rg2_base+0x28b0a0))((void*)(ULONG_PTR)owner,(int)active,(float)ms/1000.0f);
}
static void rg2_log(const RG2_SNAPSHOT *s,DWORD now,DWORD force){
 static DWORD last_ready,last_teams,last_valid;
 DWORD mask=s->present;char line[448],*q;
 if(g_rg2_logs>=1024||(!force&&mask==g_rg2_last_mask&&s->ready==last_ready&&s->teams==last_teams&&s->valid==last_valid&&g_rg2_reason==g_rg2_last_reason&&now-g_rg2_last_tick<5000))return;
 last_ready=s->ready;last_teams=s->teams;last_valid=s->valid;g_rg2_logs++;g_rg2_last_tick=now;g_rg2_last_mask=mask;g_rg2_last_reason=g_rg2_reason;
 q=m109_cat(line,"RG4 GATE tick=");q=m109_hex(q,now);
 q=m109_cat(q," snapshot_valid=");q=m109_hex(q,s->valid);
 q=m109_cat(q," present_mask=");q=m109_hex(q,mask);
 q=m109_cat(q," ready_mask=");q=m109_hex(q,s->ready);
 q=m109_cat(q," assigned_team_mask=");q=m109_hex(q,s->teams);
 q=m109_cat(q," required_mask=");q=m109_hex(q,(1UL<<g_rg3_count)-1);
 q=m109_cat(q," reason=");q=m109_hex(q,g_rg2_reason);
 q=m109_cat(q," remaining_ms=");q=m109_hex(q,g_rg2_remaining);
 q=m109_cat(q," unready_events=");q=m109_hex(q,g_rg2_unready_events);
 DWORD fresh=0;
 for(DWORD i=0;i<g_rg3_count;i++){
  if(g_rg2_members[i].seen_unready)fresh|=1UL<<i;
 }
 q=m109_cat(q," fresh_mask=");q=m109_hex(q,fresh);
 q=m109_cat(q," start_committed=");q=m109_hex(q,g_rg2_launched);*q=0;m109_atomic_line(line);
}
static DWORD rg2_scope(void){
 if(!g_rg3_count||!g_rg2_installed||!g_dedicated_advert_active||!pGetTickCount||
    g_local_instance_tag<0x70000000UL||g_local_instance_tag>=0x80000000UL)rg2_stop();
 return g_rg2_base+0x153e520;
}

/* Only a completed map controller creates the next numbered marker, inside
 * this game's isolated working directory. Check it on the lobby thread. */
static DWORD g_series_leg=1,g_series_last_check;
static DWORD g_series_rotation_owner,g_series_observing;

/* The controller may still be verifying the completed map when the native
 * lobby accepts Ready on the next one. The cursor is bound once at the
 * authenticated three-map bootstrap. Only a settled native lobby on the next
 * cursor may contribute fresh observations before its receipt arrives. */
static DWORD rg_series_next_lobby(void){
 DWORD app,base=g_rg2_base,rotation=g_series_rotation_owner;
 if(!g_rg2_launched||!rotation||g_series_leg>=3||!base)return 0;
 if(!ri3k_readable(rotation+0x2d8,8)||
     ri3k_u32(rotation+0x2d8)!=3||ri3k_u32(rotation+0x2dc)!=g_series_leg)return 0;
 if(ri3k_u32(base+0x153e520+0x68)!=7)return 0;
 app=ri3k_u32(base+0xe77b7c);
 return ri3k_readable(app,0xdc)&&
     ri3k_u32(app+0xd4)==base+0x1542da0&&ri3k_u32(app+0xd8)==base+0x1542da0;
}

static void rg_series_observe(const RG2_SNAPSHOT*s){
 if(!g_series_observing){
  mem_zero(g_rg2_members,sizeof(g_rg2_members));
  g_rg2_state=0;
  g_series_observing=1;
 }
 if(s->valid)rg2_observe_members(s);
 else{
  mem_zero(g_rg2_members,sizeof(g_rg2_members));
  g_rg2_state=0;
 }
}

static void rg_series_lobby(DWORD now){
 typedef DWORD (STDCALL *ATTR)(const char*);
 static ATTR attributes;
 if(!g_rg2_launched||g_series_leg>=3||now-g_series_last_check<250)return;
 g_series_last_check=now;
 if(!attributes&&pGetProcAddress)attributes=(ATTR)pGetProcAddress(find_module("kernel32.dll"),"GetFileAttributesA");
 if(!attributes)return;
 DWORD attr=attributes(g_series_leg==1?"Ranked-Series-2.ready":"Ranked-Series-3.ready");
 if(attr==0xffffffffUL||(attr&0x10))return;
 ++g_series_leg;
 if(!g_series_observing){
  mem_zero(g_rg2_members,sizeof(g_rg2_members));
  g_rg2_state=0;
 }
 g_series_observing=0;g_rg2_counting=0;g_rg2_remaining=0;g_rg2_since=0;
 g_rg2_launched=0;g_rg2_logs=0;
 m109_atomic_line(g_series_leg==2?"RG4 SERIES map=2":"RG4 SERIES map=3");
}

static DWORD CDECL rg2_tick(DWORD owner){
 RG2_SNAPSHOT s;DWORD now,allow,native=0;
 if(owner!=rg2_scope())rg2_stop();
 now=pGetTickCount();rg2_read(owner,&s);
 if(g_rg2_launched){
  if(rg_series_next_lobby())rg_series_observe(&s);
  else g_series_observing=0;
  rg_series_lobby(now);
 }
 if(s.valid)native=rg2_native_ready(owner);
 allow=rg2_policy(&s,native,now);
 if(g_rg2_counting)rg2_countdown(owner,1,g_rg2_remaining);
 else if(*(BYTE*)(ULONG_PTR)(owner+0xfc0))rg2_countdown(owner,0,0);
 rg2_log(&s,now,0);return allow;
}
static DWORD CDECL rg2_commit(void){
 RG2_SNAPSHOT s;DWORD owner=rg2_scope(),now=pGetTickCount();
 rg2_read(owner,&s);
 if(!rg2_policy(&s,(s.valid)?rg2_native_ready(owner):0,now)){
  rg2_countdown(owner,0,0);rg2_log(&s,now,1);return 0;
 }
 /* Existing native pending-state, game-type and load checks already passed.
  * Do not release another match in this same diagnostic process. */
 g_rg2_launched=1;g_rg2_counting=0;g_rg2_reason=7;
 rg2_log(&s,now,1);return 1;
}
__declspec(naked) static void rg2_wrap(void){__asm{
 pushfd
 pushad
 mov ebp,esp
 sub esp,220h
 and esp,0FFFFFFF0h
 fxsave [esp]
 sub esp,0Ch
 push ecx
 call rg2_tick
 add esp,10h
 mov dword ptr [ebp+1Ch],eax
 fxrstor [esp]
 mov esp,ebp
 popad
 popfd
 ret
}}
__declspec(naked) static void rg2_start_wrap(void){__asm{
 pushfd
 pushad
 mov ebp,esp
 sub esp,220h
 and esp,0FFFFFFF0h
 fxsave [esp]
 call rg2_commit
 test eax,eax
 jz denied
 fxrstor [esp]
 mov esp,ebp
 popad
 popfd
 mov edx,dword ptr [ebx]
 mov eax,dword ptr [edx+0B4h]
 jmp dword ptr [g_rg2_cont]
denied:
 fxrstor [esp]
 mov esp,ebp
 popad
 popfd
 jmp dword ptr [g_rg2_fail]
}}
/* Native 69E629..69E63D calculates changed=(old ^ requested)&mask before
 * this store. Either edge proves the same assigned connection was unready.
 * A copied/stale ready bit without an actual transition never qualifies. */
static void CDECL rg2_ready_event(DWORD peer,DWORD changed,DWORD flags){
 DWORD i;
 if(!g_rg2_installed||!peer||!(changed&1))return;
 if(g_rg2_launched){
  DWORD owner=g_rg2_base+0x153e520;
  if(!rg_series_next_lobby()){
   g_series_observing=0;
   return;
  }
  if(g_series_observing&&g_rg2_state==ri3l_state(owner)){
   for(i=0;i<g_rg3_count;i++)if(g_rg2_members[i].peer==peer&&
      g_rg2_members[i].lo==ri3k_u32(peer+0x90)&&
      g_rg2_members[i].hi==ri3k_u32(peer+0x94))break;
  }else i=g_rg3_count;
  /* A player's first message can arrive before a single lobby poll. Read the
   * actual assignment before the native store so an unrelated peer or a
   * reused connection cannot spend another player's Ready. */
  if(i==g_rg3_count){
   RG2_SNAPSHOT snapshot;
   rg2_read(owner,&snapshot);
   rg_series_observe(&snapshot);
  }
 }
 for(i=0;i<g_rg3_count;i++){
  RG2_MEMBER *member=&g_rg2_members[i];
  if(member->peer!=peer||member->lo!=ri3k_u32(peer+0x90)||
     member->hi!=ri3k_u32(peer+0x94))continue;
  member->seen_unready=1;
  if(!(flags&1)){
   g_rg2_counting=0;g_rg2_since=0;g_rg2_remaining=0;g_rg2_unready_events++;
  }
  return;
 }
}
__declspec(naked) static void rg2_ready_wrap(void){__asm{
 pushfd
 pushad
 mov ebp,esp
 sub esp,220h
 and esp,0FFFFFFF0h
 fxsave [esp]
 sub esp,4
 push eax
 push ebx
 push edi
 call rg2_ready_event
 add esp,10h
 fxrstor [esp]
 mov esp,ebp
 popad
 popfd
 mov dword ptr [edi+0B28h],eax
 jmp dword ptr [g_rg2_ready_cont]
}}
static int rg2_signatures(DWORD b){
 static const BYTE ready_store[]={0xf6,0xc3,1,0x89,0x87,0x28,0x0b,0,0,0x0f,0x84,0x81,0,0,0};
 static const BYTE s0_388620[]={0xb9};
 static const BYTE s0_388625[]={0xe8,0x86,0xd8,0xef,0xff,0x84,0xc0,0x0f,0x84,0xdd,0x00,0x00,0x00};
 static const BYTE s1_3886e8[]={0x8b,0x13,0x8b,0x82,0xb4,0x00,0x00,0x00,0x68};
 static const BYTE s1_3886f5[]={0x8b,0xcb,0xff,0xd0};
 static const BYTE s2_38885f[]={0x8b,0x13,0x8b,0x82,0xb4,0x00,0x00,0x00,0x68};
 static const BYTE s2_38886c[]={0x8b,0xcb,0xff,0xd0};
 static const BYTE s3_29e260[]={0x8b,0x81,0x28,0x0b,0x00,0x00,0x83,0xe0,0x01,0xc3};
 static const BYTE s4_28b0a0[]={0xd9,0x44,0x24,0x08,0x8b,0x44,0x24,0x04,0x56,0x51,0xd9,0x1c,0x24,0x50,0x8b,0xf1,0xe8,0x6b,0xef,0xff,0xff,0x83,0xc4,0x08,0x50,0x8b,0xce,0xe8,0xa0,0x03,0xfc,0xff,0x5e,0xc2,0x08,0x00};
 static const BYTE s5_285eb0[]={0x53,0x56,0x57,0xb3,0x01,0xe8,0xc6,0xbb,0xfb,0xff,0x8b,0xb0,0xbc,0x00,0x00,0x00,0x8d,0xb8,0xc4,0x00,0x00,0x00,0x3b,0xf7,0x74,0x41,0x8d,0x9b,0x00,0x00,0x00,0x00,0x8b,0x86,0xb8,0x00,0x00,0x00,0x6a,0x00,0x68};
 static const BYTE s5_285edd[]={0x68};
 static const BYTE s5_285ee2[]={0x6a,0x00,0x50,0xe8,0x5c,0x39,0x30,0x00,0x8b,0xb6,0xbc,0x00,0x00,0x00,0x83,0xc4,0x14,0x80,0xb8,0xb0,0x01,0x00,0x00,0x00,0x75,0x0b,0x83,0xb8,0x2c,0x0b,0x00,0x00,0x03,0x74,0x02,0x32,0xdb,0x3b,0xf7,0x75,0xc5,0x5f,0x5e,0x8a,0xc3,0x5b,0xc3};
 return b&&dsr1_bytes(b+0x29e63a,ready_store,sizeof(ready_store))&&
  dsr1_bytes(b+0x388620,s0_388620,sizeof(s0_388620))&&
  (ri3k_readable(b+0x388621,4)&&ri3k_u32(b+0x388621)==b+0x153e520)&&
  dsr1_bytes(b+0x388625,s0_388625,sizeof(s0_388625))&&
  dsr1_bytes(b+0x3886e8,s1_3886e8,sizeof(s1_3886e8))&&
  (ri3k_readable(b+0x3886f1,4)&&ri3k_u32(b+0x3886f1)==b+0x1542ca0)&&
  dsr1_bytes(b+0x3886f5,s1_3886f5,sizeof(s1_3886f5))&&
  dsr1_bytes(b+0x38885f,s2_38885f,sizeof(s2_38885f))&&
  (ri3k_readable(b+0x388868,4)&&ri3k_u32(b+0x388868)==b+0x1542ca0)&&
  dsr1_bytes(b+0x38886c,s2_38886c,sizeof(s2_38886c))&&
  dsr1_bytes(b+0x29e260,s3_29e260,sizeof(s3_29e260))&&
  dsr1_bytes(b+0x28b0a0,s4_28b0a0,sizeof(s4_28b0a0))&&
  dsr1_bytes(b+0x285eb0,s5_285eb0,sizeof(s5_285eb0))&&
  (ri3k_readable(b+0x285ed9,4)&&ri3k_u32(b+0x285ed9)==b+0xcff560)&&
  dsr1_bytes(b+0x285edd,s5_285edd,sizeof(s5_285edd))&&
  (ri3k_readable(b+0x285ede,4)&&ri3k_u32(b+0x285ede)==b+0xcf90d8)&&
  dsr1_bytes(b+0x285ee2,s5_285ee2,sizeof(s5_285ee2));
}
static void rg2_install(void){
 DWORD b;BYTE call[5],block[16],start[16],event[6];
 if(g_rg2_attempted)return;g_rg2_attempted=1;
 b=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");
 if(!pVirtualProtect||!g_guide72_flush||!pGetTickCount||!g_rg3_count||!rg2_signatures(b))rg2_stop();
 g_rg2_base=b;g_rg2_ready_cont=b+0x29e643;g_rg2_cont=b+0x3886f0;g_rg2_fail=b+0x38870f;
 block[0]=0xe9;*(DWORD*)(block+1)=0xc;block[5]=block[6]=block[7]=0x90;
 start[0]=0xe9;*(DWORD*)(start+1)=(DWORD)(ULONG_PTR)rg2_start_wrap-(b+0x3886ed);
 start[5]=start[6]=start[7]=0x90;
 call[0]=0xe8;*(DWORD*)(call+1)=(DWORD)(ULONG_PTR)rg2_wrap-(b+0x38862a);
 event[0]=0xe9;*(DWORD*)(event+1)=(DWORD)(ULONG_PTR)rg2_ready_wrap-(b+0x29e642);event[5]=0x90;
 /* Scope/continuations are initialized before a callback can become visible. */
 g_rg2_installed=1;
 if(!guide72_patch(b+0x29e63d,event,6)||!guide72_patch(b+0x38885f,block,8)||!guide72_patch(b+0x3886e8,start,8)||
    !guide72_patch(b+0x388625,call,5))rg2_stop();
 m109_atomic_line("RG4 INSTALLED immutable assigned roster; manual-ready gate; 5-second countdown; final native start recheck; one match only");
}
