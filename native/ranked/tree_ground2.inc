/* TOL2 candidate. Authority-only gate in Projectile::update, AFTER the
 * native minimum timer decrement and BEFORE all three update activation
 * paths (A, B and distance). Denial skips callback AND consumption together.
 * TOL6 also recognizes bounded travel on a continuously supported incline.
 * The slope path arms the normal native delay once, with the model's own value.
 * All native minimum-time, callback and consumption checks still run.
 * Other projectiles and non-authoritative clients retain native behavior.
 */
typedef struct {
 DWORD object,id,ability,world,component,body,last_tick;
 float settled;
 DWORD reason,mask,speed2,minimum,position[3],calls,held,allowed;
 DWORD dirty,removed,caller,pending,activated;
} TOL2_SEED;
static TOL2_SEED g_tol2_seeds[64];
typedef struct { float time, distance; } TOL6_INTERVAL;
typedef struct {
 TOL6_INTERVAL intervals[8];
 unsigned first, count;
 float previous_position[3];
 int strict_previous;
} TOL6_ROLL;
static TOL6_ROLL g_tol6_roll[64];

/* The buckets retain at least the latest 0.30 s. Including a partial extra
 * bucket conservatively counts extra travel. Continuous contact, low speed
 * and the same seed/body are checked each update before calling this. */
static int tol6_short_roll(TOL6_ROLL *roll,DWORD obj,float dt){
 float position[3],distance2=0,total_time=0,total_distance=0;
 unsigned i,tail;
 for(i=0;i<3;i++){
  position[i]=wd7_float(kbm1_u32(obj+0x3ac+4*i));
  if(!wd7_finite(position[i])){roll->count=0;return 0;}
  if(roll->count){
   float delta=position[i]-roll->previous_position[i];
   distance2+=delta*delta;
  }
 }
 for(i=0;i<3;i++)roll->previous_position[i]=position[i];
 if(!wd7_finite(distance2)||distance2>.04f)roll->count=0;
 if(!roll->count){
  roll->first=0;roll->count=1;
  roll->intervals[0].time=0;roll->intervals[0].distance=0;
  return 0;
 }
 tail=(roll->first+roll->count-1)&7;
 if(roll->intervals[tail].time>=.05f){
  if(roll->count==8){roll->first=(roll->first+1)&7;roll->count--;}
  tail=(tail+1)&7;roll->count++;
  roll->intervals[tail].time=0;roll->intervals[tail].distance=0;
 }
 roll->intervals[tail].time+=dt;
 roll->intervals[tail].distance+=wd7_sqrt(distance2);
 for(i=0;i<roll->count;i++){
  TOL6_INTERVAL *part=&roll->intervals[(roll->first+i)&7];
  total_time+=part->time;total_distance+=part->distance;
 }
 while(roll->count>1 && total_time-roll->intervals[roll->first].time>=.30f){
  total_time-=roll->intervals[roll->first].time;
  total_distance-=roll->intervals[roll->first].distance;
  roll->first=(roll->first+1)&7;roll->count--;
 }
 return total_time>=.30f && total_distance<=.20f;
}
typedef void (__thiscall *TOL6_ARM)(void*,float);
static DWORD g_tol2_enabled,g_tol2_attempted,g_tol2_cont,g_tol2_taken,g_tol2_skip,g_tol2_remove;
static DWORD g_tol2_flush_tick,g_tol2_lines;
static volatile DWORD g_tol2_lock;
__declspec(naked) static int tol2_lock(void){__asm{
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [g_tol2_lock],edx
 sete al
 movzx eax,al
 ret
}}
/* Only an unconsumed projectile linked to the verified Tree ability. */
static DWORD tol2_identity(DWORD obj){DWORD a;
 if(!guide72_range(obj,0x458,0)||kbm1_u32(obj)!=g_kbm1_base+0xb5d104||
    !*(BYTE*)(ULONG_PTR)(obj+0x386)||*(BYTE*)(ULONG_PTR)(obj+0x350))return 0;
 if(kbm1_resolve(kbm1_u32(obj+4),0x458)!=obj)return 0;
 a=kbm1_resolve(kbm1_u32(obj+0x3d4),0x1c);
 return a&&kbm1_u32(a)==g_kbm1_base+0xb57ae4?a:0;
}
/* Called while holding only our nonblocking bookkeeping lock. Native update
 * already reads this contact table without acquiring a physics lock. Bound
 * its mask/capacity before applying the verified +78 ground predicate. */
static int tol2_support(DWORD comp,DWORD *mask,int *incline){
 DWORD bits,table,cap,i;float ny;int supported=0;
 bits=kbm1_u32(comp+0x28);*mask=bits;
 if(!bits)return 0;
 table=kbm1_u32(comp+0x2c);cap=kbm1_u32(comp+0x30);
 if(!cap||cap>32||(cap<32&&(bits>>cap))||!guide72_range(table,cap*0x34,0))return -1;
 for(i=0;i<cap;i++)if(bits&(1UL<<i)){
  ny=wd7_float(kbm1_u32(table+i*0x34+0x1c));
  if(!wd7_finite(ny))return supported?1:-1;
  if(ny>.7f&&ny<=1.01f&&!*(BYTE*)(ULONG_PTR)(table+i*0x34+0x31)){
   supported=1;
   if(ny<.985f){*incline=1;return 1;}
  }
 }
 return supported;
}
typedef void (__thiscall *TOL2_VELOCITY)(void*,float*,float*);
static int CDECL tol2_gate(DWORD *saved){
 DWORD obj=saved[1],model=saved[4],sp=saved[3]+4,comp,body,world,a,id,i,oldest=0,now,reason=0,mask=0;
 float dt,speed=0,v[3],av[3];TOL2_SEED *s;TOL6_ROLL *roll;
 int incline=0,rolling_sample=0,roll_ready=0;
 if(!g_tol2_enabled||!tol2_identity(obj))return 0;
 world=kbm1_u32(g_kbm1_base+0xe79074);
 if(!guide72_range(world,0x10e,0)||*(BYTE*)(ULONG_PTR)(world+0x10d)!=1)return 0;
 /* A recognized seed with invalid support evidence waits; it is not consumed. */
 if(!tol2_lock())return 1;
 id=kbm1_u32(obj+4);a=kbm1_u32(obj+0x3d4);now=pGetTickCount();
 for(i=0;i<64;i++){
  if(g_tol2_seeds[i].object==obj&&g_tol2_seeds[i].id==id&&g_tol2_seeds[i].world==world&&g_tol2_seeds[i].ability==a)break;
  if((DWORD)(now-g_tol2_seeds[i].last_tick)>(DWORD)(now-g_tol2_seeds[oldest].last_tick))oldest=i;
 }
 if(i==64){i=oldest;mem_zero(&g_tol2_seeds[i],sizeof(TOL2_SEED));mem_zero(&g_tol6_roll[i],sizeof(TOL6_ROLL));}
 s=&g_tol2_seeds[i];roll=&g_tol6_roll[i];
 if(s->removed||(DWORD)(now-s->last_tick)>250){s->settled=0;s->component=0;s->body=0;roll->count=0;roll->strict_previous=0;}
 s->object=obj;s->id=id;s->world=world;s->ability=a;s->last_tick=now;s->removed=0;++s->calls;
 comp=kbm1_resolve(kbm1_u32(obj+0xa0),0x34);body=0;
 dt=wd7_float(kbm1_u32(sp+0x40));
 if(!guide72_range(model,0x408,0)||kbm1_resolve(kbm1_u32(obj+0x1c),0x408)!=model||kbm1_u32(model)!=g_kbm1_base+0xb4d4ac){reason=2;goto decision;}
 if(!comp||comp!=kbm1_u32(sp+0x3c)||kbm1_u32(comp)!=g_kbm1_base+0xb309cc){reason=3;goto decision;}
 body=kbm1_u32(comp+0x18);
 if(!guide72_range(body,0x1a0,0)||kbm1_u32(body+0xa0)!=g_kbm1_base+0xbe8f8c||*(BYTE*)(ULONG_PTR)(body+0xa8)!=4){reason=3;goto decision;}
 if(s->component!=comp||s->body!=body){s->settled=0;roll->count=0;roll->strict_previous=0;}
 /* Same getter used by the retail settling branch; first output is linear. */
 ((TOL2_VELOCITY)(ULONG_PTR)(g_kbm1_base+0x2116b0))((void*)(ULONG_PTR)obj,v,av);
 for(i=0;i<3;i++)if(!wd7_finite(v[i])){reason=4;goto decision;}
 speed=v[0]*v[0]+v[1]*v[1]+v[2]*v[2];
 if(!wd7_finite(speed)||speed>1.f){reason=4;goto decision;}
 i=tol2_support(comp,&mask,&incline);
 if(i!=1){reason=i?5:6;goto decision;}
 if(!wd7_finite(dt)||dt<=0||dt>.1f){reason=7;goto decision;}
 if(incline){
  rolling_sample=1;
  roll_ready=tol6_short_roll(roll,obj,dt);
 }
 if(speed>.2f){reason=4;goto decision;}
 if(roll->strict_previous)s->settled+=dt;else s->settled=0;
 if(s->settled>.25f)s->settled=.25f;
 if(s->settled<.2f)reason=8;
 decision:
 if(!rolling_sample)roll->count=0;
 roll->strict_previous=(reason==0||reason==8);
 if(!roll->strict_previous)s->settled=0;
 if(roll_ready && wd7_float(kbm1_u32(obj+0x3f8))<=0){
  /* Native arming writes its configured timer. Calling it again while armed
   * would continually reset that timer. Only use models with ground arming. */
  float delay=wd7_float(kbm1_u32(model+0x3e4));
  if(wd7_finite(delay)&&delay>=0 &&
     (*(BYTE*)(ULONG_PTR)(model+0x401)||(int)kbm1_u32(model+0x3ec)>0)){
   if(!*(BYTE*)(ULONG_PTR)(obj+0x3ec))
    ((TOL6_ARM)(ULONG_PTR)(g_kbm1_base+0x4cf580))((void*)(ULONG_PTR)obj,delay);
   reason=0;
  }
 }
 s->component=comp;s->body=body;
 if(s->reason!=reason||s->calls==1)s->dirty=1;
 s->reason=reason;s->mask=mask;s->speed2=wd7_bits(speed);
 s->minimum=kbm1_u32(obj+0x3f8);for(i=0;i<3;i++)s->position[i]=kbm1_u32(obj+0x3ac+i*4);
 s->pending=*(BYTE*)(ULONG_PTR)(obj+0x386);s->activated=*(BYTE*)(ULONG_PTR)(obj+0x350);
 if(reason)++s->held;else ++s->allowed;
 g_tol2_lock=0;return reason!=0;
}
/* Observe normal seed removal, including callback consumption. This does not
 * prevent removal or infer camera/despawn causality from a missing entity. */
static void CDECL tol2_removed(DWORD obj,DWORD caller){DWORD i;
 if(!g_tol2_enabled||!tol2_lock())return;
 for(i=0;i<64;i++)if(g_tol2_seeds[i].object==obj&&guide72_range(obj,0x458,0)&&g_tol2_seeds[i].id==kbm1_u32(obj+4)){
  g_tol2_seeds[i].removed=1;g_tol2_seeds[i].caller=caller-g_kbm1_base;
  g_tol2_seeds[i].pending=*(BYTE*)(ULONG_PTR)(obj+0x386);
  g_tol2_seeds[i].activated=*(BYTE*)(ULONG_PTR)(obj+0x350);
  g_tol2_seeds[i].dirty=1;break;
 }
 g_tol2_lock=0;
}
static void tol2_flush(DWORD now){DWORD i,j,n=0;TOL2_SEED rows[8];char line[640],*p;
 if(!g_tol2_enabled||g_tol2_lines>=256||(DWORD)(now-g_tol2_flush_tick)<1000||!tol2_lock())return;
 g_tol2_flush_tick=now;
 for(i=0;i<64&&n<8;i++)if(g_tol2_seeds[i].dirty){rows[n++]=g_tol2_seeds[i];g_tol2_seeds[i].dirty=0;}
 g_tol2_lock=0;
 for(i=0;i<n&&g_tol2_lines<256;i++){
  p=m109_cat(line,"TOL2 SEED");wd1_field(&p," id=",rows[i].id);wd1_field(&p," reason=",rows[i].reason);
  wd1_field(&p," calls=",rows[i].calls);wd1_field(&p," held=",rows[i].held);wd1_field(&p," allowed=",rows[i].allowed);
  wd1_field(&p," settled_float=",wd7_bits(rows[i].settled));wd1_field(&p," contact_mask=",rows[i].mask);
  wd1_field(&p," speed_squared_float=",rows[i].speed2);wd1_field(&p," minimum_float=",rows[i].minimum);
  p=m109_cat(p," position_float=");for(j=0;j<3;j++){p=m109_hex(p,rows[i].position[j]);if(j<2)*p++=',';}
  wd1_field(&p," removed=",rows[i].removed);wd1_field(&p," caller_rva=",rows[i].caller);
  wd1_field(&p," pending=",rows[i].pending);wd1_field(&p," activated=",rows[i].activated);
  *p=0;m109_atomic_line(line);++g_tol2_lines;
 }
}
__declspec(naked) static void tol2_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,0x210
 and esp,0xfffffff0
 fxsave [esp]
 fninit
 cld
 push ebx
 call tol2_gate
 add esp,4
 test eax,eax
 jnz denied
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jne taken
 jmp dword ptr [g_tol2_cont]
 taken:
 jmp dword ptr [g_tol2_taken]
 denied:
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jmp dword ptr [g_tol2_skip]
}}
__declspec(naked) static void tol2_remove_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,0x210
 and esp,0xfffffff0
 fxsave [esp]
 fninit
 cld
 push dword ptr [ebx+36]
 push dword ptr [ebx+24]
 call tol2_removed
 add esp,8
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 jmp dword ptr [g_tol2_remove]
}}
static int tol2_patch(DWORD address,const BYTE *bytes,DWORD count){DWORD old,tmp,i;int ok;
 if(!pVirtualProtect((void*)(ULONG_PTR)address,count,0x40,&old))return 0;
 for(i=0;i<count;i++)((BYTE*)(ULONG_PTR)address)[i]=bytes[i];
 ok=g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffffUL,(void*)(ULONG_PTR)address,count)!=0;
 if(!pVirtualProtect((void*)(ULONG_PTR)address,count,old,&tmp))ok=0;
 return ok&&guide72_signature(address,bytes,count);
}
static void tol2_install(void){DWORD b=g_kbm1_base,orig,wrap;BYTE patch[6];
 static const BYTE branch[]={0x0f,0x85,0xb0,0x00,0x00,0x00};
 static const BYTE minimum[]={0xf3,0x0f,0x11,0x86,0xf8,0x03,0x00,0x00};
 static const BYTE arm[]={0xf3,0x0f,0x10,0x44,0x24,0x04,0xc6,0x81,0xec,0x03,0,0,1,
  0xf3,0x0f,0x11,0x81,0xf4,0x03,0,0,0xc2,4,0};
 static const BYTE support[]={0x53,0x8b,0x59,0x28,0x85,0xdb};
 if(g_tol2_attempted||!b)return;g_tol2_attempted=1;
 if(!pVirtualProtect||!g_guide72_flush||!pGetTickCount||
 !guide72_signature(b+0x4d4bd9,branch,6)||!guide72_signature(b+0x4d4bd1,minimum,8)||
 !guide72_signature(b+0x4cf5a4,arm,sizeof(arm))||!guide72_signature(b+0x215840,support,6)||kbm1_u32(b+0xb5d1b4)!=b+0x4d4590||
 kbm1_u32(b+0xb5d158)!=b+0x4d0630)goto fail;
 g_tol2_cont=b+0x4d4bdf;g_tol2_taken=b+0x4d4c8f;g_tol2_skip=b+0x4d5282;g_tol2_remove=b+0x4d0630;
 wrap=(DWORD)(ULONG_PTR)tol2_remove_wrap;orig=g_tol2_remove;
 if(!tol2_patch(b+0xb5d158,(BYTE*)&wrap,4)){tol2_patch(b+0xb5d158,(BYTE*)&orig,4);goto fail;}
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)tol2_wrap-(b+0x4d4bde);patch[5]=0x90;
 if(!tol2_patch(b+0x4d4bd9,patch,6)){
  tol2_patch(b+0x4d4bd9,branch,6);tol2_patch(b+0xb5d158,(BYTE*)&orig,4);goto fail;
 }
 g_tol2_enabled=1;m109_atomic_line("TOL6 INSTALLED: grounded seeds accept short slow rolls on slopes");return;
 fail:m109_atomic_line("TOL2 DISABLED: unsupported signature or installation failure; no tree behavior change enabled");
}
