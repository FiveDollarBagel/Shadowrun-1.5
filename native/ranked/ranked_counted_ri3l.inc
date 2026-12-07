/* RI3l/RDE2: retire a single-slot reservation only when its observed
 * connection and account are already represented in the native used count.
 * Supports the immutable two-account diagnostic and eight-account ranked
 * roster only, and requires the native live capacity to match that roster.
 * No release on reply reuse alone; no capacity or admission bypass.
 */
typedef struct {
 DWORD valid,owner,state,keylo,keyhi,timelo,timehi,uidlo,uidhi,connlo,connhi;
} RI3L_LINK;
static RI3L_LINK g_ri3l_links[16];
static DWORD g_ri3l_enabled,g_ri3l_logs;
static void ri3l_sweep(void);
static int ri3l_active(void){return g_ri3l_enabled&&g_dedicated_advert_active&&
 g_local_instance_tag>=0x70000000UL&&g_local_instance_tag<0x80000000UL;}
static DWORD ri3l_capacity(DWORD owner){
 if(!ri3l_active()||(!g_rg3_count||g_rg3_count>16)||
    !ri3k_readable(owner,0x1141)||*(BYTE*)(ULONG_PTR)(owner+0x1140)!=g_rg3_count)return 0;
 return g_rg3_count;
}
static DWORD ri3l_state(DWORD owner){
 DWORD h,s;if(!ri3k_readable(owner,0xe2c))return 0;
 h=ri3k_u32(owner+0xe28);if(!ri3k_readable(h,12))return 0;
 s=ri3k_u32(h+8);return ri3k_readable(s,0x198)?s:0;
}
static int ri3l_equal(DWORD p,DWORD lo,DWORD hi){return ri3k_u32(p)==lo&&ri3k_u32(p+4)==hi;}
static int ri3l_peer_slot(DWORD state,DWORD lo,DWORD hi,DWORD*out){
 DWORD node=ri3k_u32(state+0x18c),end=state+0x194,i=0,j,seen[32],record,n=0;
 DWORD records[32],slots[32],connlo[32],connhi[32],slot;
 while(node!=end){
  if(i==32||!ri3k_readable(node,0xc0))return 0;
  for(j=0;j<i;j++)if(seen[j]==node)return 0;seen[i]=node;
  record=ri3k_u32(node+0xb8);if(!ri3k_readable(record,0xe0))return 0;
  slot=ri3k_u32(record+0xdc);if(slot>=32)return 0;
  for(j=0;j<i;j++)if(records[j]==record||slots[j]==slot||
    (connlo[j]==ri3k_u32(record+0x90)&&connhi[j]==ri3k_u32(record+0x94)))return 0;
  records[i]=record;slots[i]=slot;connlo[i]=ri3k_u32(record+0x90);connhi[i]=ri3k_u32(record+0x94);i++;
  if(ri3l_equal(record+0x90,lo,hi)){*out=slot;n++;}
  node=ri3k_u32(node+0xbc);
 }
 return n==1&&*out<32;
}
static void ri3l_log(const char*kind,DWORD index,const RI3L_LINK*m,DWORD used,DWORD reserved){
 char line[320],*q;if(g_ri3l_logs>=128)return;g_ri3l_logs++;
 q=m109_cat(line,"RI3L ");q=m109_cat(q,kind);
 q=m109_cat(q," tick=");q=m109_hex(q,pGetTickCount?pGetTickCount():0);
 q=m109_cat(q," index=");q=m109_hex(q,index);
 q=m109_cat(q," uid=");q=m109_hex(q,m->uidhi);q=m109_hex(q,m->uidlo);
 q=m109_cat(q," reserve_id=");q=m109_hex(q,m->keyhi);q=m109_hex(q,m->keylo);
 q=m109_cat(q," used=");q=m109_hex(q,used);
 q=m109_cat(q," reserved=");q=m109_hex(q,reserved);*q=0;m109_atomic_line(line);
}
static void ri3l_observe(DWORD owner,DWORD message){
 DWORD state,i,e,n=0,index=0,slot=0,lo,hi;RI3L_LINK*m;
 if(!ri3l_capacity(owner)||!ri3k_readable(message,0x230)||ri3k_u32(message+0x1dc)!=1)return;
 lo=ri3k_u32(message+0xc0);hi=ri3k_u32(message+0xc4);
 if(!ri3_allowed_uid(((ULONGLONG)hi<<32)|lo))return;
 state=ri3l_state(owner);if(!state)return;
 if(!ri3l_peer_slot(state,ri3k_u32(message+0x110),ri3k_u32(message+0x114),&slot))return;
 for(i=0;i<16;i++){
  e=owner+0x88+i*0x60;
  if(ri3k_u32(e)==1&&ri3k_u32(e+4)==1&&
     ri3l_equal(e+0x50,ri3k_u32(message+0x228),ri3k_u32(message+0x22c))){index=i;n++;}
 }
 if(n!=1)return;e=owner+0x88+index*0x60;m=&g_ri3l_links[index];
 /* An ambiguous association never replaces the first observed identity. */
 if(m->valid&&m->owner==owner&&m->state==state&&
    ri3l_equal(e+0x50,m->keylo,m->keyhi)&&ri3l_equal(e+0x58,m->timelo,m->timehi)){
  if(m->uidlo!=lo||m->uidhi!=hi||m->connlo!=ri3k_u32(message+0x110)||m->connhi!=ri3k_u32(message+0x114))m->valid=2;
  return;
 }
 m->valid=1;m->owner=owner;m->state=state;m->uidlo=lo;m->uidhi=hi;
 m->keylo=ri3k_u32(e+0x50);m->keyhi=ri3k_u32(e+0x54);
 m->timelo=ri3k_u32(e+0x58);m->timehi=ri3k_u32(e+0x5c);
 m->connlo=ri3k_u32(message+0x110);m->connhi=ri3k_u32(message+0x114);
 ri3l_log("TRACK",index,m,ri3k_u32(state+0xc8),0);
 ri3l_sweep();
}
static DWORD ri3l_reconcile(DWORD owner,DWORD sp,DWORD used,DWORD reserved,DWORD allowed){
 DWORD state,node,end,i,j,n=0,seen[32],users[32],keyslo[32],keyshi[32];
 DWORD sum=0,e,mask=0,released=0,slot=0,matches;RI3L_LINK*m;
 if(!allowed||allowed!=ri3l_capacity(owner)||!used||used>allowed||!reserved||reserved>allowed)return reserved;
 state=ri3l_state(owner);if(!state||ri3k_u32(state+0xc8)!=used)return reserved;
 if(sp>0xffffffe7UL||!guide72_range(sp+0x14,4,1)||ri3k_u32(sp+0x14)!=reserved)return reserved;
 /* The native user container's size is precisely state+C8h. Walk the
  * same entries as 25A260/25A980 and require the entire size to agree. */
 node=ri3k_u32(state+0x5c);end=state+0x68;
 while(node!=end){
  if(n>=used||!ri3k_readable(node,0x5c))return reserved;
  for(j=0;j<n;j++)if(seen[j]==node)return reserved;seen[n]=node;
  users[n]=ri3k_u32(node+0x50);if(!ri3k_readable(users[n],0xf0))return reserved;
  keyslo[n]=ri3k_u32(node+0x48);keyshi[n]=ri3k_u32(node+0x4c);
  if(!ri3l_equal(users[n]+0xa0,keyslo[n],keyshi[n]))return reserved;
  if(!ri3_allowed_uid(((ULONGLONG)keyshi[n]<<32)|keyslo[n])||ri3k_u32(users[n]+0xec)>=32)return reserved;
  for(j=0;j<n;j++)if((keyslo[n]==keyslo[j]&&keyshi[n]==keyshi[j])||
    ri3k_u32(users[n]+0xec)==ri3k_u32(users[j]+0xec))return reserved;
  n++;node=ri3k_u32(node+0x54);
 }
 if(n!=used)return reserved;
 for(i=0;i<16;i++){e=owner+0x88+i*0x60;if(ri3k_u32(e+4)>allowed)return reserved;sum+=ri3k_u32(e+4);}
 if(sum!=reserved)return reserved;
 for(i=0;i<16;i++){
  e=owner+0x88+i*0x60;m=&g_ri3l_links[i];
  if(m->valid!=1||m->owner!=owner||m->state!=state||ri3k_u32(e)!=1||ri3k_u32(e+4)!=1||
     !ri3l_equal(e+0x50,m->keylo,m->keyhi)||!ri3l_equal(e+0x58,m->timelo,m->timehi))continue;
  if(!ri3l_peer_slot(state,m->connlo,m->connhi,&slot))continue;
  matches=0;
  for(j=0;j<n;j++)if(keyslo[j]==m->uidlo&&keyshi[j]==m->uidhi&&ri3k_u32(users[j]+0xec)==slot)matches++;
  if(matches!=1||!guide72_range(e+4,4,1))continue;
  mask|=1UL<<i;released++;
 }
 if(!released||released>reserved)return reserved;
 for(i=0;i<16;i++)if(mask&(1UL<<i)){
  e=owner+0x88+i*0x60;*(DWORD*)(ULONG_PTR)(e+4)=0;
  ri3l_log("CONSUMED_COUNTED_PLAYER",i,&g_ri3l_links[i],used,reserved-released);
  g_ri3l_links[i].valid=0;
 }
 *(DWORD*)(ULONG_PTR)(sp+0x14)=reserved-released;
 return reserved-released;
}
/* Membership/advertisement callbacks let us consume a completed join before
 * it leaves again. Capacity checks remain a second opportunity to reconcile.
 * This never treats the callback itself as proof of membership. */
static void ri3l_sweep(void){
 DWORD i,j,owner,state,used,sum,e,frame[6],seen[16],n=0,allowed;
 if(!ri3l_active())return;
 for(i=0;i<16;i++)if(g_ri3l_links[i].valid==1){
  owner=g_ri3l_links[i].owner;
  for(j=0;j<n;j++)if(seen[j]==owner)break;
  if(j!=n)continue;seen[n++]=owner;
  allowed=ri3l_capacity(owner);if(!allowed)continue;
  state=ri3l_state(owner);if(!state||state!=g_ri3l_links[i].state)continue;
  used=ri3k_u32(state+0xc8);if(!used||used>allowed)continue;
  sum=0;
  for(j=0;j<16;j++){e=owner+0x88+j*0x60;if(ri3k_u32(e+4)>allowed)break;sum+=ri3k_u32(e+4);}
  if(j!=16||sum>allowed||!sum)continue;
  frame[5]=sum;ri3l_reconcile(owner,(DWORD)(ULONG_PTR)frame,used,sum,allowed);
 }
}

static int ri3l_signatures(DWORD b){
 static const BYTE s0[]={0x8b,0x51,0x54,0x8b,0x44,0x24,0x04,0x57,0x8d,0x79,0x60,0x3b,0xd7,0x89,0x10,0x74,0x2d,0x56,0x8b,0x74,0x24,0x10,0x53,0x85,0xf6,0x8b,0x08,0x74,0x05,0x8d,0x56,0x48,0xeb,0x02,0x33,0xd2,0x8b,0x59,0x48,0x3b,0x1a,0x75,0x08,0x8b,0x59,0x4c,0x3b,0x5a,0x04,0x74,0x09,0x8b,0x49,0x54,0x3b,0xcf,0x89,0x08,0x75,0xdb,0x5b,0x5e,0x5f};
 static const BYTE s1[]={0x8b,0x44,0x24,0x04,0x56,0x57,0x8b,0xf1,0x50,0x8d,0x4c,0x24,0x10,0x51,0x8d,0x4e,0x08,0x33,0xff,0xe8,0xc8,0xf8,0xff,0xff,0x8b,0x44,0x24,0x0c,0x83,0xc6,0x68,0x3b,0xc6,0x74,0x08,0x8b,0x40,0x50,0x5f,0x5e,0xc2,0x04,0x00,0x8b,0xc7,0x5f,0x5e,0xc2};
 static const BYTE s2[]={0x8b,0x8e,0x28,0x0e,0x00,0x00,0x8b,0x49,0x08,0x53,0xe8,0x5b,0x8b,0x01,0x00,0x8b,0x4c,0x24,0x18,0x05,0xa8,0x00,0x00,0x00,0x50,0x81,0xc1,0x98,0x00,0x00,0x00,0xe8,0x06,0xcc,0xff,0xff};
 static const BYTE s3[]={0x8d,0x78,0x08,0x8d,0x46,0x58,0x50,0x8d,0x4c,0x24,0x10,0x51,0x8b,0xcf,0xe8,0x4f,0xba,0xff,0xff,0x8b,0x00,0x8b,0x48,0x58,0x8b,0x50,0x54,0x89,0x51,0x54,0x89,0x4a,0x58};
 return b&&dsr1_bytes(b+0x25a260,s0,sizeof(s0))&&dsr1_bytes(b+0x25a980,s1,sizeof(s1))&&dsr1_bytes(b+0x241e16,s2,sizeof(s2))&&dsr1_bytes(b+0x25e7fe,s3,sizeof(s3));
}
static void ri3l_install(void){
 DWORD b=(DWORD)(ULONG_PTR)find_module("Shadowrun.exe");
 if(!g_ri3k_enabled||!ri3l_signatures(b)){
  m109_atomic_line("RI3L NOT_ENABLED prerequisite/signature mismatch");return;
 }
 g_ri3l_enabled=1;
 m109_atomic_line("RI3L RDE2 ENABLED: assigned roster capacity; single-slot reservations reconciled only against counted native users and matching connections");
}
