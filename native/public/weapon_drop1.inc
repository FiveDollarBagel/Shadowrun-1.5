/* WD13: WD12 release behavior plus three-second native settling grace. */
typedef struct {
 DWORD total,kept,invalid,captured,pawn_skipped,weapon_skipped,words[3][16];
} WD8_CONTACTS;
typedef struct {
 DWORD start[3],end[3];WD8_CONTACTS sweep,overlap;
} WD8_CAST_LOG;
typedef struct {
 DWORD serial,stage,thread,frame,pawn,bid,weapon,wid,world,authority,slot;
 DWORD begin,release,query_seen,query_count,header,last,samples;
 DWORD start[3],chosen[3],pawn_pos[3],velocity[3],angular[3],applied[3];
 DWORD contacts,contact_words[8][12];
 DWORD prep_mask,start_seen,active_slot,saved_slot,requested_slot,owner_before;
 DWORD before[3],pre_update[3],post_update[3];
 DWORD fix_mask,fix_attempted,final_velocity[3];
 DWORD wd7_status,wd7_component_vt,wd7_shape,wd7_filter,wd7_sweeps,wd7_hits,wd7_initial,wd7_back;
 DWORD wd7_origin[3],wd7_hit[12];
 DWORD wd8_pawn_root,wd8_pawn_filter,wd8_other_root;
 WD8_CAST_LOG wd8_casts[5];
 DWORD wd15_trials,wd15_paths,wd15_path_rejects,wd15_supports,wd15_support_rejects;
 DWORD wd16_vertical,wd16_extra_trials,wd16_pass;
 DWORD wd18_found,wd18_dx,wd18_dz,wd18_cast,wd18_trials;
 DWORD wd19_extended,wd19_accepted,wd19_rejected;
 DWORD wd20_trials,wd20_paths,wd20_root;
} WD1_DROP;
static WD1_DROP g_wd1_drops[16];
#include "weapon_wall7.inc"
static DWORD g_wd1_enabled,g_wd1_attempted,g_wd1_cont[7],g_wd1_physics_addr,g_wd4_one_addr;
static DWORD g_wd1_serial,g_wd1_overflow,g_wd1_reported_overflow;
static volatile DWORD g_wd1_lock;
__declspec(naked) static int CDECL wd1_lock(void){__asm{
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [g_wd1_lock],edx
 sete al
 movzx eax,al
 ret
}}
static void wd1_vec(DWORD *out,DWORD address){DWORD j;
 for(j=0;j<3;j++)out[j]=0x7fc00000UL;
 if(address&&guide72_range(address,12,0))for(j=0;j<3;j++)out[j]=*(DWORD*)(ULONG_PTR)(address+j*4);
}
static void wd1_position(DWORD *out,DWORD object){DWORD t;
 t=kbm1_resolve(kbm1_u32(object+0x60),0xc0);
 wd1_vec(out,t?t+0xb4:0);
}
#include "weapon_physics11.inc"
static void wd13_arm(DWORD,const WD1_DROP *);
static void wd13_log(DWORD,DWORD,DWORD,DWORD);
static void CDECL wd1_capture(DWORD event,DWORD *saved){
 DWORD pawn=saved[0],weapon=saved[1],sp=(DWORD)(ULONG_PTR)(saved+9);
 DWORD bid,wid,now,tid,i,j,k,data,n,index=16;WD1_DROP *r;
 if(!g_wd1_enabled||!pGetTickCount||!pGetCurrentThreadId)return;
 /* Event 44 now runs with four release arguments already pushed. */
 if(event==44)sp+=16;
 if(!guide72_range(pawn,0xfa0,0)||!guide72_range(weapon,0x450,0)||
    !guide72_range(sp,0x180,0))return;
 bid=kbm1_u32(pawn+4);wid=kbm1_u32(weapon+4);
 if(!bid||!wid||kbm1_resolve(bid,0xfa0)!=pawn||kbm1_resolve(wid,0x450)!=weapon)return;
 now=pGetTickCount();tid=pGetCurrentThreadId();
 if(!wd1_lock())return;
 for(i=0;i<16;i++)if(g_wd1_drops[i].stage&&g_wd1_drops[i].thread==tid&&
   g_wd1_drops[i].frame==sp&&g_wd1_drops[i].wid==wid&&g_wd1_drops[i].bid==bid&&
   g_wd1_drops[i].pawn==pawn&&g_wd1_drops[i].weapon==weapon&&g_wd1_drops[i].stage<3){index=i;break;}
 if(event==40||(event==41&&(index==16||g_wd1_drops[index].start_seen))){
  index=16;for(i=0;i<16;i++)if(!g_wd1_drops[i].stage){index=i;break;}
  if(index==16){++g_wd1_overflow;g_wd1_lock=0;return;}
  r=&g_wd1_drops[index];mem_zero(r,sizeof(*r));
  r->serial=++g_wd1_serial;r->stage=1;r->thread=tid;r->frame=sp;
  r->pawn=pawn;r->bid=bid;r->weapon=weapon;r->wid=wid;r->begin=now;
  r->world=kbm1_u32(g_kbm1_base+0xe79074);
  r->authority=guide72_range(r->world,0x10e,0)?*(BYTE*)(ULONG_PTR)(r->world+0x10d):0xffffffffUL;
  r->slot=guide72_range(saved[2],0x10,0)?*(BYTE*)(ULONG_PTR)(saved[2]+0xc):0xffffffffUL;
  wd1_vec(r->before,0);wd1_vec(r->pre_update,0);wd1_vec(r->post_update,0);
  wd1_vec(r->start,0);wd1_vec(r->velocity,0);
  wd1_position(r->pawn_pos,pawn);
 }
 if(index<16){
  r=&g_wd1_drops[index];
  if(event==40){
   r->prep_mask|=1;wd1_position(r->before,weapon);
   r->active_slot=*(BYTE*)(ULONG_PTR)(pawn+0x833);
   r->saved_slot=*(BYTE*)(ULONG_PTR)(pawn+0x834);
   r->requested_slot=*(BYTE*)(ULONG_PTR)(pawn+0x835);
   r->owner_before=kbm1_u32(weapon+0x44c);
  }else if(event==45){r->prep_mask|=2;wd1_position(r->pre_update,weapon);}
  else if(event==46){r->prep_mask|=4;wd1_position(r->post_update,weapon);}
  else if(event==41){
   r->start_seen=1;wd1_vec(r->start,sp+0xe8);wd1_vec(r->velocity,sp+0x48);
  }else if(event==42){
   r->query_seen=1;r->query_count=kbm1_u32(sp+0x168);r->stage=2;
   /* hkAllCdPointCollector +10/+14 array pointer/count; native addCdPoint
    * at 66DA40 appends exactly 0x30 bytes per root-contact record.
    * Copy while collector is alive. Never retain or dereference its pointers
    * later. Words 8..11 are root collidable pointers / shape keys, raw only. */
   data=kbm1_u32(sp+0x164);n=r->query_count;
   if(n>8)n=8;
   if(r->query_count<=128&&n&&data&&guide72_range(data,n*48,0)){
    for(j=0;j<n;j++)for(k=0;k<12;k++)r->contact_words[j][k]=*(DWORD*)(ULONG_PTR)(data+j*48+k*4);
    r->contacts=n;
   }
  }
  else if(event==44&&!r->fix_attempted){
   r->fix_attempted=1;
   if(r->start_seen&&(DWORD)(now-r->begin)<=1000)r->fix_mask=wd7_adjust(r,sp);
  }
  else if(event==43){
   r->release=now;r->stage=3;wd13_arm(index,r);
   if(g_wd11_ready){g_wd11_records[index].serial=r->serial;g_wd11_records[index].last=now;
    wd11_read(r,&g_wd11_records[index].release);}wd1_vec(r->chosen,sp+0xe8);
   wd1_vec(r->angular,sp+0x3c);wd1_position(r->applied,weapon);wd1_vec(r->final_velocity,sp+0x48);
  }
 }
 g_wd1_lock=0;
}
static void wd1_field(char **p,const char *name,DWORD value){*p=m109_cat(*p,name);*p=m109_hex(*p,value);}
static void wd1_vector(char **p,const char *name,const DWORD *v){DWORD j;
 *p=m109_cat(*p,name);for(j=0;j<3;j++){if(j)*p=m109_cat(*p,",");*p=m109_hex(*p,v[j]);}
}
#include "weapon_settle13.inc"
__declspec(noinline) static void wd8_log_contacts(DWORD serial,DWORD cast,DWORD kind,const WD8_CONTACTS *c){
 DWORD i,k;char line[768],*p;
 p=m109_cat(line,"WD8 CONTACTS");wd1_field(&p," id=",serial);wd1_field(&p," cast=",cast);
 wd1_field(&p," kind=",kind);wd1_field(&p," total=",c->total);wd1_field(&p," kept=",c->kept);
 wd1_field(&p," invalid=",c->invalid);wd1_field(&p," captured=",c->captured);*p=0;m109_atomic_line(line);
 p=m109_cat(line,"WD8 SELF");wd1_field(&p," id=",serial);wd1_field(&p," cast=",cast);
 wd1_field(&p," kind=",kind);wd1_field(&p," pawn_skipped=",c->pawn_skipped);
 wd1_field(&p," weapon_skipped=",c->weapon_skipped);*p=0;m109_atomic_line(line);
 for(i=0;i<c->captured;i++){
  p=m109_cat(line,"WD8 CONTACT");wd1_field(&p," id=",serial);wd1_field(&p," cast=",cast);
  wd1_field(&p," kind=",kind);wd1_field(&p," index=",i);p=m109_cat(p," words=");
  for(k=0;k<16;k++){if(k)p=m109_cat(p,",");p=m109_hex(p,c->words[i][k]);}
  *p=0;m109_atomic_line(line);
 }
}
#include "weapon_path_log17.inc"
__declspec(noinline) static void wd1_sample(DWORD now){
 DWORD i,j,k,age,end,object,pos[3],flags,owner,need_header,over;WD1_DROP r;
 char line[768],*p;
 if(!g_wd1_enabled)return;
 if(wd1_lock()){
  over=g_wd1_overflow;g_wd1_lock=0;
  if(over!=g_wd1_reported_overflow){g_wd1_reported_overflow=over;p=m109_cat(line,"WD1 OVERFLOW");wd1_field(&p," skipped=",over);*p=0;m109_atomic_line(line);}
 }
 for(i=0;i<16;i++){
  if(!wd1_lock())continue;
  if(!g_wd1_drops[i].stage){g_wd1_lock=0;continue;}
  age=now-g_wd1_drops[i].begin;
  if(g_wd1_drops[i].stage<3&&age<5000){g_wd1_lock=0;continue;}
  if(g_wd1_drops[i].samples&&now-g_wd1_drops[i].last<(age<2000?25:100)){
   g_wd1_lock=0;continue;
  }
  need_header=!g_wd1_drops[i].header;g_wd1_drops[i].header=1;
  g_wd1_drops[i].last=now;++g_wd1_drops[i].samples;r=g_wd1_drops[i];
  g_wd1_lock=0;
  if(need_header){
   wd17_log(i,r.serial);
   p=m109_cat(line,"WD1 RELEASE");wd1_field(&p," id=",r.serial);wd1_field(&p," tick=",r.begin);
   wd1_field(&p," ready=",r.stage==3);wd1_field(&p," authority=",r.authority);
   wd1_field(&p," pawn=",r.bid);wd1_field(&p," weapon=",r.wid);wd1_field(&p," slot=",r.slot);
   wd1_field(&p," query_seen=",r.query_seen);wd1_field(&p," query_count=",r.query_count);
   wd1_vector(&p," pawn_xyz=",r.pawn_pos);wd1_vector(&p," start_xyz=",r.start);
   wd1_vector(&p," chosen_xyz=",r.chosen);wd1_vector(&p," applied_xyz=",r.applied);
   wd1_vector(&p," velocity_xyz=",r.velocity);wd1_vector(&p," angular_xyz=",r.angular);
   *p=0;m109_atomic_line(line);
   p=m109_cat(line,"WD4 PREP");wd1_field(&p," id=",r.serial);wd1_field(&p," mask=",r.prep_mask);
   wd1_field(&p," start_seen=",r.start_seen);wd1_field(&p," active_slot=",r.active_slot);
   wd1_field(&p," saved_slot=",r.saved_slot);wd1_field(&p," requested_slot=",r.requested_slot);
   wd1_field(&p," owner_before=",r.owner_before);wd1_vector(&p," before_xyz=",r.before);
   wd1_vector(&p," pre_update_xyz=",r.pre_update);wd1_vector(&p," post_update_xyz=",r.post_update);
   *p=0;m109_atomic_line(line);
   p=m109_cat(line,"WD10 LAUNCH");wd1_field(&p," id=",r.serial);wd1_field(&p," attempted=",r.fix_attempted);
   wd1_field(&p," contact_mask=",r.fix_mask);wd1_vector(&p," before_xyz=",r.velocity);
   wd1_vector(&p," after_xyz=",r.final_velocity);*p=0;m109_atomic_line(line);
   p=m109_cat(line,"WD10 QUERY");wd1_field(&p," id=",r.serial);wd1_field(&p," status=",r.wd7_status);
   wd1_field(&p," component_vt=",r.wd7_component_vt);wd1_field(&p," shape_type=",r.wd7_shape);
   wd1_field(&p," filter=",r.wd7_filter);wd1_field(&p," casts=",r.wd7_sweeps);
   wd1_field(&p," sweep_hits=",r.wd7_hits);wd1_field(&p," start_hits=",r.wd7_initial);
   wd1_field(&p," back=",r.wd7_back);wd1_vector(&p," origin=",r.wd7_origin);
   wd1_vector(&p," point=",r.wd7_hit);wd1_vector(&p," normal=",r.wd7_hit+4);
   wd1_field(&p," distance=",r.wd7_hit[7]);*p=0;m109_atomic_line(line);
   p=m109_cat(line,"WD15 SEARCH");wd1_field(&p," id=",r.serial);
   wd1_field(&p," trials=",r.wd15_trials);wd1_field(&p," paths=",r.wd15_paths);
   wd1_field(&p," path_rejects=",r.wd15_path_rejects);wd1_field(&p," supports=",r.wd15_supports);
   wd1_field(&p," support_rejects=",r.wd15_support_rejects);*p=0;m109_atomic_line(line);
   p=m109_cat(line,"WD16 SEARCH");wd1_field(&p," id=",r.serial);
   wd1_field(&p," vertical=",r.wd16_vertical);wd1_field(&p," extra_trials=",r.wd16_extra_trials);
   wd1_field(&p," chosen_pass=",r.wd16_pass);*p=0;m109_atomic_line(line);
   p=m109_cat(line,"WD18 SEARCH");wd1_field(&p," id=",r.serial);
   wd1_field(&p," found=",r.wd18_found);wd1_field(&p," source_cast=",r.wd18_cast);
   wd1_field(&p," dx=",r.wd18_dx);wd1_field(&p," dz=",r.wd18_dz);
   wd1_field(&p," trials=",r.wd18_trials);*p=0;m109_atomic_line(line);
   p=m109_cat(line,"WD19 SUPPORT");wd1_field(&p," id=",r.serial);
   wd1_field(&p," extended=",r.wd19_extended);wd1_field(&p," accepted=",r.wd19_accepted);
   wd1_field(&p," rejected=",r.wd19_rejected);*p=0;m109_atomic_line(line);
   p=m109_cat(line,"WD20 SEARCH");wd1_field(&p," id=",r.serial);
   wd1_field(&p," trials=",r.wd20_trials);wd1_field(&p," item_paths=",r.wd20_paths);
   wd1_field(&p," item_root=",r.wd20_root);*p=0;m109_atomic_line(line);
   if(r.wd7_sweeps){
    p=m109_cat(line,"WD8 ROOTS");wd1_field(&p," id=",r.serial);
    wd1_field(&p," pawn=",r.wd8_pawn_root);wd1_field(&p," pawn_filter=",r.wd8_pawn_filter);
    wd1_field(&p," other_weapon=",r.wd8_other_root);*p=0;m109_atomic_line(line);
    for(j=0;j<r.wd7_sweeps&&j<5;j++){
     p=m109_cat(line,"WD8 CAST");wd1_field(&p," id=",r.serial);wd1_field(&p," cast=",j==4&&r.wd7_sweeps>5?r.wd7_sweeps-1:j);
     wd1_vector(&p," start=",r.wd8_casts[j].start);wd1_vector(&p," end=",r.wd8_casts[j].end);
     *p=0;m109_atomic_line(line);
     wd8_log_contacts(r.serial,j==4&&r.wd7_sweeps>5?r.wd7_sweeps-1:j,0,&r.wd8_casts[j].sweep);
     wd8_log_contacts(r.serial,j==4&&r.wd7_sweeps>5?r.wd7_sweeps-1:j,1,&r.wd8_casts[j].overlap);
    }
   }
   for(j=0;j<r.contacts;j++){
    p=m109_cat(line,"WD2 CONTACT");wd1_field(&p," id=",r.serial);wd1_field(&p," index=",j);
    wd1_field(&p," total=",r.query_count);wd1_field(&p," captured=",r.contacts);
    p=m109_cat(p," words=");
    for(k=0;k<12;k++){if(k)p=m109_cat(p,",");p=m109_hex(p,r.contact_words[j][k]);}
    *p=0;m109_atomic_line(line);
   }
  }
  if(!SR_COMPACT_TRACE){wd11_sample(i,&r,now,need_header);wd13_log(i,r.serial,now,need_header);}
  if(SR_COMPACT_TRACE&&need_header){
   p=m109_cat(line,"WD1 DROP");wd1_field(&p," tick=",now);wd1_field(&p," id=",r.serial);
   wd1_field(&p," authority=",r.authority);wd1_field(&p," status=",r.wd7_status);
   wd1_field(&p," weapon=",r.wid);wd1_field(&p," trials=",r.wd15_trials);
   wd1_vector(&p," chosen_xyz=",r.chosen);wd1_vector(&p," applied_xyz=",r.applied);
   *p=0;m109_atomic_line(line);
  }
  end=0;object=0;flags=0;owner=0;wd1_vec(pos,0);
  if(kbm1_u32(g_kbm1_base+0xe79074)!=r.world)end=1;
  else if(r.stage<3)end=2;
  else {
   object=kbm1_resolve(r.wid,0x450);
   if(object!=r.weapon)end=3;
   else {
    flags=kbm1_u32(object+0x28);owner=kbm1_u32(object+0x44c);
    wd1_position(pos,object);
    if(flags&8)end=4;
    else if(owner)end=6; /* Do not conflate a later rethrow of the same GUID. */
    else if(age>=5000||r.samples>=128)end=5;
   }
  }
  if(!SR_COMPACT_TRACE){p=m109_cat(line,"WD1 POSITION");wd1_field(&p," id=",r.serial);wd1_field(&p," tick=",now);
  wd1_field(&p," age_ms=",age);wd1_field(&p," sample=",r.samples);wd1_field(&p," flags=",flags);
  wd1_field(&p," owner=",owner);wd1_field(&p," end=",end);wd1_vector(&p," xyz=",pos);
  *p=0;m109_atomic_line(line);
  }
  if(end&&wd1_lock()){
   if(g_wd1_drops[i].serial==r.serial)g_wd1_drops[i].stage=0;
   g_wd1_lock=0;
  }
 }
}

__declspec(naked) static void wd1_start_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 41
 call wd1_capture
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 lea ecx,[edi+0xa0]
 jmp dword ptr [g_wd1_cont]
}}
__declspec(naked) static void wd1_query_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 42
 call wd1_capture
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 cmp dword ptr [esp+0x168],0
 jmp dword ptr [g_wd1_cont+4]
}}
__declspec(naked) static void wd1_finish_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 43
 call wd1_capture
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 mov eax,dword ptr [g_wd1_physics_addr]
 mov eax,dword ptr [eax]
 jmp dword ptr [g_wd1_cont+8]
}}
__declspec(naked) static void wd4_before_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 40
 call wd1_capture
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 cmp byte ptr [esi+0x428],dl
 jmp dword ptr [g_wd1_cont+12]
}}
__declspec(naked) static void wd4_pre_update_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 45
 call wd1_capture
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 push eax
 mov eax,dword ptr [g_wd4_one_addr]
 movss xmm0,dword ptr [eax]
 pop eax
 jmp dword ptr [g_wd1_cont+16]
}}
__declspec(naked) static void wd4_post_update_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 46
 call wd1_capture
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 cmp eax,1
 lea ecx,[esi+0x440]
 jmp dword ptr [g_wd1_cont+20]
}}
__declspec(naked) static void wd8_launch_wrap(void){__asm{
 /* Replay final native angular Z initialization BEFORE intervention. */
 movss dword ptr [esp+0x54],xmm0
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 push 44
 call wd1_capture
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jmp dword ptr [g_wd1_cont+24]
}}
static const KBM1_HOOK wd1_hooks[]={
 {0x5455b2,6,{0x8d,0x8f,0xa0,0,0,0},wd1_start_wrap},
 {0x5456aa,8,{0x83,0xbc,0x24,0x68,0x01,0,0,0},wd1_query_wrap},
 {0x545928,5,{0xa1,0xc4,0x90,0x27,0x01},wd1_finish_wrap},
 {0x545311,6,{0x38,0x96,0x28,0x04,0,0},wd4_before_wrap},
 {0x5453a8,8,{0xf3,0x0f,0x10,0x05,0x38,0xb0,0xf0,0},wd4_pre_update_wrap},
 {0x5453c8,9,{0x83,0xf8,0x01,0x8d,0x8e,0x40,0x04,0,0},wd4_post_update_wrap},
 {0x545920,6,{0xf3,0x0f,0x11,0x44,0x24,0x54},wd8_launch_wrap},
};
static void wd1_expected(DWORD i,BYTE *b){DWORD j;
 for(j=0;j<wd1_hooks[i].n;j++)b[j]=wd1_hooks[i].bytes[j];
 if(i==2)*(DWORD*)(b+1)=g_kbm1_base+0xe790c4;
 if(i==4)*(DWORD*)(b+4)=g_kbm1_base+0xb0b038;
}
static void wd1_install(void){DWORD i,j,done=0,base=g_kbm1_base;BYTE expected[12],patch[12];
 if(g_wd1_attempted||!base)return;g_wd1_attempted=1;
 if(!wd7_signatures())goto disabled;
 if(!pVirtualProtect||!g_guide72_flush||!pGetTickCount||!pGetCurrentThreadId)goto disabled;
 for(i=0;i<7;i++){
  wd1_expected(i,expected);
  if(!guide72_signature(base+wd1_hooks[i].rva,expected,wd1_hooks[i].n))goto disabled;
  g_wd1_cont[i]=base+wd1_hooks[i].rva+wd1_hooks[i].n;
 }
 g_wd1_physics_addr=base+0xe790c4;g_wd4_one_addr=base+0xb0b038;
 for(i=0;i<7;i++){
  for(j=0;j<12;j++)patch[j]=0x90;
  patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)wd1_hooks[i].wrapper-(base+wd1_hooks[i].rva+5);
  if(!guide72_patch(base+wd1_hooks[i].rva,patch,wd1_hooks[i].n))goto rollback;
  ++done;
 }
 g_wd11_ready=wd11_signatures();
 g_wd1_enabled=1;wd13_install();m109_atomic_line(g_wd11_ready?"WD14 INSTALLED: GU3 includes accepted WD20 wall placement and settling guards":"WD14 INSTALLED: downward wall drop; physics diagnostics DISABLED (signature mismatch)");return;
 rollback:
 while(done){--done;wd1_expected(done,expected);if(!guide72_patch(base+wd1_hooks[done].rva,expected,wd1_hooks[done].n))m109_atomic_line("WD13 ROLLBACK_WARNING: inactive replay wrapper remains");}
 disabled:m109_atomic_line("WD13 DISABLED: unsupported signatures or install failure");
}
