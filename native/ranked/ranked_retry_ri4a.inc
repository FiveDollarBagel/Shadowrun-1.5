/* RI4a: a new one-slot request may reclaim only its own abandoned reservation.
 * Old and new connections must both be absent from the complete peer list;
 * the account must be absent from the complete counted-user list. Never infer
 * abandonment from age, a missing packet, or a failed pointer read.
 * Existing protected transport/admission and native capacity checks still run.
 */
static DWORD g_ri4a_logs;
static DWORD ri4a_retry(DWORD owner,DWORD message,DWORD sp,DWORD used,DWORD requested,DWORD reserved,DWORD allowed){
 DWORD state,lo,hi,clo,chi,klo,khi,i,j,n,e,index=0,candidates=0,node,end,record;
 DWORD seen[32],records[32],connlo[32],connhi[32],userlo[2],userhi[2],sum=0;
 RI3L_LINK*m=0;char line[384],*q;
 if(!ri3l_active()||used!=1||requested!=1||reserved!=1||allowed!=2)return reserved;
 if(!ri3k_readable(message,0x230)||ri3k_u32(message+0x1dc)!=requested)return reserved;
 lo=ri3k_u32(message+0xc0);hi=ri3k_u32(message+0xc4);
 if(!ri3_allowed_uid(((ULONGLONG)hi<<32)|lo))return reserved;
 clo=ri3k_u32(message+0x110);chi=ri3k_u32(message+0x114);
 klo=ri3k_u32(message+0x228);khi=ri3k_u32(message+0x22c);
 if(!(clo|chi)||!(klo|khi))return reserved;
 state=ri3l_state(owner);if(!state||ri3k_u32(state+0xc8)!=used)return reserved;
 if(sp>0xffffffe7UL||!guide72_range(sp+0x14,4,1)||ri3k_u32(sp+0x14)!=reserved)return reserved;
 for(i=0;i<16;i++){
  e=owner+0x88+i*0x60;if(ri3k_u32(e+4)>2)return reserved;sum+=ri3k_u32(e+4);
  m=&g_ri3l_links[i];
  if(m->valid!=1||m->owner!=owner||m->state!=state||m->uidlo!=lo||m->uidhi!=hi||
     ri3k_u32(e)!=1||ri3k_u32(e+4)!=1||!ri3l_equal(e+0x50,m->keylo,m->keyhi)||
     !ri3l_equal(e+0x58,m->timelo,m->timehi))continue;
  if((m->keylo==klo&&m->keyhi==khi)||(m->connlo==clo&&m->connhi==chi))return reserved;
  index=i;candidates++;
 }
 if(sum!=reserved||candidates!=1)return reserved;m=&g_ri3l_links[index];
 /* Validate the entire native used-user list; missing data is not absence. */
 node=ri3k_u32(state+0x5c);end=state+0x68;n=0;
 while(node!=end){
  if(n>=used||!ri3k_readable(node,0x5c))return reserved;
  for(j=0;j<n;j++)if(seen[j]==node)return reserved;seen[n]=node;
  record=ri3k_u32(node+0x50);if(!ri3k_readable(record,0xf0))return reserved;
  userlo[n]=ri3k_u32(node+0x48);userhi[n]=ri3k_u32(node+0x4c);
  if(!ri3l_equal(record+0xa0,userlo[n],userhi[n])||!(userlo[n]|userhi[n]))return reserved;
  if(userlo[n]==lo&&userhi[n]==hi)return reserved;
  for(j=0;j<n;j++)if(userlo[j]==userlo[n]&&userhi[j]==userhi[n])return reserved;
  n++;node=ri3k_u32(node+0x54);
 }
 if(n!=used)return reserved;
 /* Walk to the sentinel with strict bounds, unique nodes, records and IDs. */
 node=ri3k_u32(state+0x18c);end=state+0x194;n=0;
 while(node!=end){
  if(n>=32||!ri3k_readable(node,0xc0))return reserved;
  for(j=0;j<n;j++)if(seen[j]==node)return reserved;seen[n]=node;
  record=ri3k_u32(node+0xb8);if(!ri3k_readable(record,0xe0))return reserved;
  records[n]=record;connlo[n]=ri3k_u32(record+0x90);connhi[n]=ri3k_u32(record+0x94);
  if(!(connlo[n]|connhi[n])||ri3k_u32(record+0xdc)>=32)return reserved;
  for(j=0;j<n;j++)if(records[j]==record||(connlo[j]==connlo[n]&&connhi[j]==connhi[n]))return reserved;
  if((connlo[n]==m->connlo&&connhi[n]==m->connhi)||(connlo[n]==clo&&connhi[n]==chi))return reserved;
  n++;node=ri3k_u32(node+0xbc);
 }
 if(!n)return reserved; /* A live used player with no peer list is inconsistent. */
 e=owner+0x88+index*0x60;if(!guide72_range(e+4,4,1))return reserved;
 *(DWORD*)(ULONG_PTR)(e+4)=0;*(DWORD*)(ULONG_PTR)(sp+0x14)=reserved-1;
 if(g_ri4a_logs<64){
  g_ri4a_logs++;q=m109_cat(line,"RI4A RECLAIM_ABANDONED_RETRY tick=");q=m109_hex(q,pGetTickCount?pGetTickCount():0);
  q=m109_cat(q," uid=");q=m109_hex(q,hi);q=m109_hex(q,lo);
  q=m109_cat(q," old_reserve=");q=m109_hex(q,m->keyhi);q=m109_hex(q,m->keylo);
  q=m109_cat(q," old_connection=");q=m109_hex(q,m->connhi);q=m109_hex(q,m->connlo);
  q=m109_cat(q," new_connection=");q=m109_hex(q,chi);q=m109_hex(q,clo);
  q=m109_cat(q," used=");q=m109_hex(q,used);q=m109_cat(q," reserved=");q=m109_hex(q,reserved-1);
  *q=0;m109_atomic_line(line);
 }
 m->valid=0;return reserved-1;
}
