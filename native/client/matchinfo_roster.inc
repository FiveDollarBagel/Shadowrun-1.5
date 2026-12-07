/* MI1 read-only current GameUser snapshot.
 * Retail Shadowrun.exe SHA256 c03c4e4e5b04ed972b013b5a124c8e37b339b5c58a1ae82ff1f2c0df95e6d567.
 * Dependencies: existing DWORD, WORD, BYTE, ULONG_PTR, CDECL, guide72_range.
 * Call only after mi_roster_signatures(base) passes. base = loaded EXE base.
 * Uses retail network critical section through its paired native entry points.
 * Does not call native population/render methods or modify a player/session.
 */
#define MI_ROSTER_MAX 16
typedef struct { WORD name[33]; DWORD team,xuid_lo,xuid_hi; } MI_ROSTER_PLAYER;
typedef struct {
 DWORD connected,complete,count;
 MI_ROSTER_PLAYER player[MI_ROSTER_MAX];
 WORD map_label[260],mode_label[260];
} MI_ROSTER_SNAPSHOT;
typedef void (CDECL *MI_ROSTER_LOCK)(void);
static DWORD mi_roster_u32(DWORD p){return *(const DWORD*)(ULONG_PTR)p;}
static int mi_roster_bytes(DWORD p,const BYTE *want,DWORD n){DWORD i;if(!guide72_range(p,n,0))return 0;for(i=0;i<n;i++)if(((const BYTE*)(ULONG_PTR)p)[i]!=want[i])return 0;return 1;}
static int mi_roster_signatures(DWORD base){
 static const BYTE getter[]={0x8b,0x81,0x28,0x0e,0,0,0x8b,0x40,8,0x83,0xc0,8,0xc3};
 static const BYTE traversal[]={0x8b,0x70,0x54,0x83,0xc0,0x60,0x3b,0xf0};
 static const BYTE unlock[]={0x83,0x41,0x30,0xff,0x51,0xff,0x15};
 if(!mi_roster_bytes(base+0x23d950,getter,sizeof(getter))||!mi_roster_bytes(base+0x3166d2,traversal,sizeof(traversal))||!mi_roster_bytes(base+0x2586e0,unlock,sizeof(unlock)))return 0;
 /* Relocated operands cannot be compared to preferred-base byte literals. */
 if(!guide72_range(base+0x231550,10,0)||!guide72_range(base+0x231560,0xd4,0))return 0;
 if(*(const BYTE*)(ULONG_PTR)(base+0x231550)!=0xb9||mi_roster_u32(base+0x231551)!=base+0xe7a000)return 0;
 if(*(const BYTE*)(ULONG_PTR)(base+0x231555)!=0xe9||base+0x23155a+mi_roster_u32(base+0x231556)!=base+0x258720)return 0;
 if(mi_roster_u32(base+0xc3314c)!=base+0xcef804||mi_roster_u32(base+0xb3e2d4)!=base+0xc33140)return 0;
 return 1;
}
static void mi_roster_text(WORD *out,DWORD cap,DWORD p){
 DWORD i;out[0]=0;if(!p||!guide72_range(p,cap*2,0))return;
 for(i=0;i+1<cap;i++){WORD c=((const WORD*)(ULONG_PTR)p)[i];if(!c)break;out[i]=(c<32||c==127)?32:c;}
 out[i]=0;
}
/* Pure read equivalent to the native lobby's GameType name path at 714D90.
 * 4EA990 decodes the serialized string pointer by XOR AAAAAAAA.
 * Exact known multiplayer GameType vtables; no game method is called.
 * Returns no label while loading/tearing down or for an unknown class.
 */
static void mi_roster_mode(DWORD base,WORD *out,DWORD cap){
 DWORD game,vt,p;out[0]=0;
 if(!guide72_range(base+0xe7905c,4,0))return;
 game=mi_roster_u32(base+0xe7905c);
 if(!game||!guide72_range(game,0x40,0))return;
 vt=mi_roster_u32(game);
 if(vt!=base+0xb486b4&&vt!=base+0xb489a4&&vt!=base+0xb48c84)return;
 p=mi_roster_u32(game+0x3c)^0xaaaaaaaaUL;
 mi_roster_text(out,cap,p);
}
static void mi_roster_capture(DWORD base,MI_ROSTER_SNAPSHOT *s){
 DWORD i,j,manager=base+0x153e520,owner,collection,node,end,user,next,seen[MI_ROSTER_MAX];
 BYTE *zero=(BYTE*)s;for(i=0;i<sizeof(*s);i++)zero[i]=0;
 /* Same pair around native lobby and score-list traversals: 0x631550/0x631560. */
 ((MI_ROSTER_LOCK)(ULONG_PTR)(base+0x231550))();
 if(!guide72_range(manager,0xe2c,0)||mi_roster_u32(manager+0x68)!=7)goto done;
 owner=mi_roster_u32(manager+0xe28);
 if(!owner||!guide72_range(owner,12,0))goto done;
 collection=mi_roster_u32(owner+8);
 if(!collection||collection>0xffffff00UL)goto done;
 collection+=8;
 if(!guide72_range(collection,0xc4,0))goto done;
 end=collection+0x60;node=mi_roster_u32(collection+0x54);
 s->connected=1;
 for(i=0;node!=end&&i<MI_ROSTER_MAX;i++){
  if(!node||!guide72_range(node,0x58,0))goto done;
  for(j=0;j<i;j++)if(seen[j]==node)goto done;
  seen[i]=node;user=mi_roster_u32(node+0x50);next=mi_roster_u32(node+0x54);
  if(!user||!guide72_range(user,0x190,0)||mi_roster_u32(user)!=base+0xb3e2d8)goto done;
  /* RTTI COL offset=0: User and GameUser share this primary base address. */
  mi_roster_text(s->player[i].name,33,user+0xf4);
  s->player[i].team=mi_roster_u32(user+0x18c); /* 0=RNA Global, 1=Lineage; retain other values as unassigned. */
  s->player[i].xuid_lo=mi_roster_u32(user+0xa0);
  s->player[i].xuid_hi=mi_roster_u32(user+0xa4);
  s->count=i+1;node=next;
 }
 if(node!=end)goto done;
 s->complete=1;
 /* No cached lobby/browser labels. Live GameType's own localized name only. */
 mi_roster_mode(base,s->mode_label,260);
done:
 ((MI_ROSTER_LOCK)(ULONG_PTR)(base+0x231560))();
 if(!s->complete){s->count=0;s->map_label[0]=0;s->mode_label[0]=0;}
}
