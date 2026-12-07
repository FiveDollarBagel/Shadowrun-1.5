/* WD11 diagnostic only: no physics setters, activation, extra casts or body
 * writes. Immediate snapshot runs under the retail drop's existing lock.
 * Later snapshots use that same verified lock across sampling threads.
 * Disk logging happens after unlocking. Raw contact/state words are evidence,
 * not a claim that a contact is currently supporting the weapon. */
typedef struct {
 DWORD status,body,world,motion_vt,motion_type,state_a9,counts_aaac;
 DWORD island,island28,filter,component1c,contact_mask,contact_capacity;
 DWORD contact_valid,contact_count,contact_saved,contact_index[3],contacts[3][13];
 DWORD velocity[3],angular[3],body_xyz[3],actor_xyz[3],pawn_xyz[3],flags,owner;
} WD11_BODY;
typedef struct {DWORD serial,last;WD11_BODY release;} WD11_RECORD;
static WD11_RECORD g_wd11_records[16];
static DWORD g_wd11_ready;
static void wd1_field(char **,const char *,DWORD);
static void wd1_vector(char **,const char *,const DWORD *);
typedef void (__thiscall *WD11_LOCK)(void*);
static int wd11_signatures(void){
 static const BYTE enter[]={0x56,0x8b,0xf1,0x8b,0x46,0x1c,0x57,0x50};
 static const BYTE leave[]={0x56,0x57,0x8b,0xf1,0x68,0,0,0xff,0xff};
 static const BYTE getter[]={0x55,0x8b,0xec,0x83,0xe4,0xf0,0x83,0xec,0x20,0x8b,0x41,0x18,0xf3,0x0f,0x10,0x80,0x80,0x01,0,0};
 return guide72_signature(g_kbm1_base+0x7bb660,enter,sizeof(enter))&&
 guide72_signature(g_kbm1_base+0x7bb6a0,leave,sizeof(leave))&&
 guide72_signature(g_kbm1_base+0x215250,getter,sizeof(getter));
}
/* Caller owns the native physics lock. Re-resolve full entity generations. */
__declspec(noinline) static void wd11_read(const WD1_DROP *r,WD11_BODY *d){
 DWORD obj,comp,body,manager,world,island,pawn,table,cap,i,j,mask;
 mem_zero(d,sizeof(*d));d->island28=0xffffffffUL;
 wd1_vec(d->velocity,0);wd1_vec(d->angular,0);wd1_vec(d->body_xyz,0);
 wd1_vec(d->actor_xyz,0);wd1_vec(d->pawn_xyz,0);
 d->status=2;if(!g_wd11_ready)return;
 d->status=3;
 if(kbm1_u32(g_kbm1_base+0xe79074)!=r->world)return;
 obj=kbm1_resolve(r->wid,0x450);if(!obj||obj!=r->weapon)return;
 d->flags=kbm1_u32(obj+0x28);d->owner=kbm1_u32(obj+0x44c);
 d->status=8;if(d->owner||(d->flags&8))return;
 d->status=4;manager=kbm1_u32(g_kbm1_base+0xe790c4);
 if(!guide72_range(manager,0x158,0))return;
 world=kbm1_u32(manager+0x154);if(!guide72_range(world,0x74,0))return;
 d->status=5;comp=kbm1_resolve(kbm1_u32(obj+0xa0),0x44);
 if(!comp||kbm1_u32(comp)!=g_kbm1_base+0xb309cc)return;
 d->status=6;body=kbm1_u32(comp+0x18);
 if(!guide72_range(body,0x1a0,0)||kbm1_u32(body+8)!=world)return;
 d->body=body;d->world=world;d->filter=kbm1_u32(body+0x2c);
 d->motion_vt=kbm1_u32(body+0xa0);d->motion_type=*(BYTE*)(ULONG_PTR)(body+0xa8);
 d->state_a9=*(BYTE*)(ULONG_PTR)(body+0xa9);d->counts_aaac=kbm1_u32(body+0xaa);
 /* The retail velocity getter 615250 directly reads +180/+190 for this
  * RigidBodyGlue. Preserve raw bits, including nonfinite values. */
 wd1_vec(d->velocity,body+0x180);wd1_vec(d->angular,body+0x190);
 wd1_vec(d->body_xyz,body+0xe0);wd1_position(d->actor_xyz,obj);
 pawn=kbm1_resolve(r->bid,0xfa0);
 if(pawn&&pawn==r->pawn)wd1_position(d->pawn_xyz,pawn);
 island=kbm1_u32(body+0x90);d->island=island;
 if(guide72_range(island,0x29,0))d->island28=*(BYTE*)(ULONG_PTR)(island+0x28);
 d->component1c=kbm1_u32(comp+0x1c);mask=kbm1_u32(comp+0x28);
 d->contact_mask=mask;cap=kbm1_u32(comp+0x30);d->contact_capacity=cap;
 /* Native callback 616410 uses a 32-bit live mask and 0x34-byte slots.
  * Save at most three; mark malformed/corrupt buffers instead of reading. */
 if(cap<=32&&!(cap<32&&(mask>>cap))){
  table=kbm1_u32(comp+0x2c);
  if(!mask||guide72_range(table,cap*0x34,0)){
   d->contact_valid=1;
   for(i=0;i<cap;i++)if(mask&(1UL<<i)){
    ++d->contact_count;if(d->contact_saved>=3)continue;
    d->contact_index[d->contact_saved]=i;
    for(j=0;j<13;j++)d->contacts[d->contact_saved][j]=kbm1_u32(table+i*0x34+j*4);
    ++d->contact_saved;
   }
  }
 }
 d->status=1;
}
__declspec(noinline) static void wd11_log(DWORD id,DWORD phase,DWORD age,const WD11_BODY *d){
 char line[768],*p;DWORD i,j;
 p=m109_cat(line,"WD11 BODY");wd1_field(&p," id=",id);wd1_field(&p," phase=",phase);
 wd1_field(&p," age_ms=",age);wd1_field(&p," status=",d->status);
 wd1_field(&p," body=",d->body);wd1_field(&p," world=",d->world);
 wd1_field(&p," motion_vt=",d->motion_vt);wd1_field(&p," motion_type=",d->motion_type);
 wd1_field(&p," state_a9=",d->state_a9);wd1_field(&p," counts_aaac=",d->counts_aaac);
 wd1_field(&p," island=",d->island);wd1_field(&p," island28=",d->island28);
 wd1_field(&p," filter=",d->filter);wd1_field(&p," component1c=",d->component1c);
 wd1_field(&p," flags=",d->flags);wd1_field(&p," owner=",d->owner);
 wd1_vector(&p," velocity=",d->velocity);wd1_vector(&p," angular=",d->angular);
 wd1_vector(&p," body_xyz=",d->body_xyz);wd1_vector(&p," actor_xyz=",d->actor_xyz);
 wd1_vector(&p," pawn_xyz=",d->pawn_xyz);*p=0;m109_atomic_line(line);
 p=m109_cat(line,"WD11 TOUCHES");wd1_field(&p," id=",id);wd1_field(&p," phase=",phase);
 wd1_field(&p," age_ms=",age);wd1_field(&p," valid=",d->contact_valid);
 wd1_field(&p," mask=",d->contact_mask);wd1_field(&p," capacity=",d->contact_capacity);
 wd1_field(&p," count=",d->contact_count);wd1_field(&p," saved=",d->contact_saved);
 *p=0;m109_atomic_line(line);
 for(i=0;i<d->contact_saved;i++){
  p=m109_cat(line,"WD11 TOUCH");wd1_field(&p," id=",id);wd1_field(&p," phase=",phase);
  wd1_field(&p," age_ms=",age);wd1_field(&p," slot=",d->contact_index[i]);p=m109_cat(p," words=");
  for(j=0;j<13;j++){if(j)p=m109_cat(p,",");p=m109_hex(p,d->contacts[i][j]);}
  *p=0;m109_atomic_line(line);
 }
}
/* No extra query or log I/O under the physics lock. Subsequent reads are
 * limited to 10 Hz, five seconds. Both threads use the native physics lock. */
__declspec(noinline) static void wd11_sample(DWORD index,const WD1_DROP *r,DWORD now,DWORD initial){
 WD11_BODY d;DWORD manager,age=now-r->begin,emit=0;char line[160],*p;
 if(!g_wd11_ready||index>=16||r->stage!=3)return;
 if(!wd1_lock())return;
 if(g_wd11_records[index].serial==r->serial){
  if(initial){d=g_wd11_records[index].release;emit=1;}
 }
 g_wd1_lock=0;if(emit){
  p=m109_cat(line,"WD11a THREADS");wd1_field(&p," id=",r->serial);
  wd1_field(&p," drop_thread=",r->thread);
  wd1_field(&p," sample_thread=",pGetCurrentThreadId?pGetCurrentThreadId():0);
  *p=0;m109_atomic_line(line);wd11_log(r->serial,0,r->release-r->begin,&d);
 }
 if(age>5000)return;
 if(!wd1_lock())return;
 if(g_wd11_records[index].serial!=r->serial||
   (!initial&&now-g_wd11_records[index].last<100)){g_wd1_lock=0;return;}
 g_wd11_records[index].last=now;g_wd1_lock=0;
 manager=kbm1_u32(g_kbm1_base+0xe790c4);
 if(!guide72_range(manager,0x158,0))return;
 ((WD11_LOCK)(ULONG_PTR)(g_kbm1_base+0x7bb660))((void*)(ULONG_PTR)(manager+0x130));
 if(kbm1_u32(g_kbm1_base+0xe790c4)==manager)wd11_read(r,&d);
 else {mem_zero(&d,sizeof(d));d.status=4;}
 ((WD11_LOCK)(ULONG_PTR)(g_kbm1_base+0x7bb6a0))((void*)(ULONG_PTR)(manager+0x130));
 wd11_log(r->serial,1,age,&d);
}
