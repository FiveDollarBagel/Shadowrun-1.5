/* JUMP3 /199.20.3. Normal human jumps, including moving slope takeoff:
 * suppress stale support while ascending,
 * integrate vertical displacement at the midpoint, retain native 30Hz apex.
 * Corrections run only for actors selected by the human-input diagnostic.
 */
static DWORD g_jump2_enabled,g_jump2_logs;
static volatile DWORD g_jump2_lock;
typedef struct {
 DWORD pawn,identity,controller,active;
 float last_mid,last_dt,last_g;
} JUMP2_STATE;
static JUMP2_STATE g_jump2_states[32];
static struct {
 DWORD pawn,controller,input,output,state,slot,valid,supported;
 float original_y,dt,g;
} g_jump2_call;
__declspec(naked) static int CDECL jump2_try_lock(void){__asm{
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [g_jump2_lock],edx
 sete al
 movzx eax,al
 ret
}}
static float jump2_sqrt(float x){float y;__asm{
 fld x
 fsqrt
 fstp y
 }return y;}
static int jump2_near(float a,float b){float d=a-b;return d>=-0.002f&&d<=0.002f;}
static int jump2_normal(DWORD pawn,DWORD input){BYTE *w=(BYTE*)(ULONG_PTR)pawn,*in=(BYTE*)(ULONG_PTR)input;
 float dt=*(float*)(in+0x68),gy=*(float*)(in+0x94);
 return !w[0x8e8]&&!w[0xcf0]&&!w[0x8c4]&&!w[0x8c5]&&!in[0x30]&&
  !*(BYTE*)(ULONG_PTR)(*(DWORD*)(in+0xa0)+0x64)&&
  dt>0.0f&&dt<=0.25f&&gy< -0.1f&&gy>=-100.0f&&
  jump2_near(*(float*)(in+0x10),0)&&jump2_near(*(float*)(in+0x14),1)&&jump2_near(*(float*)(in+0x18),0)&&
  jump2_near(*(float*)(in+0x90),0)&&jump2_near(*(float*)(in+0x98),0)&&jump2_near(*(float*)(in+0x54),0);
}
static void jump2_log(DWORD pawn,float incoming_v,float native_v,float target_h,float corrected_v){char line[300],*p=line;union{float f;DWORD u;} v;
 return; /* HD54: observer log disabled; corrective calculation untouched. */
 if(g_jump2_logs++>=64)return;
 p=m109_cat(p,"JUMP3 LAUNCH pawn=");p=m109_hex(p,pawn);
 v.f=incoming_v;p=m109_cat(p," incoming_v_bits=");p=m109_hex(p,v.u);
 v.f=native_v;p=m109_cat(p," native_v_bits=");p=m109_hex(p,v.u);
 v.f=target_h;p=m109_cat(p," reference_h_bits=");p=m109_hex(p,v.u);
 v.f=corrected_v;p=m109_cat(p," midpoint_v_bits=");p=m109_hex(p,v.u);*p=0;m109_atomic_line(line);
}
static void jump2_stop(DWORD pawn,DWORD reason,float observed,float expected){char line[230],*p=line;char digits[16];union{float f;DWORD u;} v;
 return; /* HD54: observer log disabled; correction state unchanged. */
 if(g_jump2_logs++>=64)return;p=m109_cat(p,"JUMP3 STOP pawn=");p=m109_hex(p,pawn);
 p=m109_cat(p," reason=");u32dec(digits,reason);p=m109_cat(p,digits);
 v.f=observed;p=m109_cat(p," observed_bits=");p=m109_hex(p,v.u);
 v.f=expected;p=m109_cat(p," expected_bits=");p=m109_hex(p,v.u);*p=0;m109_atomic_line(line);
}
static void CDECL jump2_select(DWORD pawn){DWORD i,free_slot=32;JUMP2_STATE *s=0;
 if(!g_jump2_enabled||!pawn||!jump2_try_lock())return;
 for(i=0;i<32;++i){JUMP2_STATE *q=&g_jump2_states[i];
  if(q->pawn==pawn){s=q;break;}if(free_slot==32&&!q->active)free_slot=i;
 }
 if(!s&&free_slot<32){s=&g_jump2_states[free_slot];mem_zero(s,sizeof(*s));s->pawn=pawn;}
 if(s&&s->identity!=*(DWORD*)(ULONG_PTR)(pawn+4)){s->identity=*(DWORD*)(ULONG_PTR)(pawn+4);s->active=0;}
 g_jump2_lock=0;
}
static void CDECL jump2_pre(DWORD pawn,DWORD controller,DWORD input,DWORD output){
 DWORD i,state;JUMP2_STATE *s=0;BYTE *in=(BYTE*)(ULONG_PTR)input;
 if(!g_jump2_enabled||!jump2_try_lock())return;
 for(i=0;i<32;++i){JUMP2_STATE *q=&g_jump2_states[i];
  if(q->pawn==pawn){s=q;break;}
 }
 if(!s)goto skip;
 if(s->identity!=*(DWORD*)(ULONG_PTR)(pawn+4)||s->controller!=controller){
  s->identity=*(DWORD*)(ULONG_PTR)(pawn+4);s->controller=controller;s->active=0;
 }
 state=*(DWORD*)(ULONG_PTR)(*(DWORD*)(ULONG_PTR)(controller+0x4c)+0xc);
 if(!jump2_normal(pawn,input)||(state!=1&&state!=2)){if(s->active||state==1)jump2_stop(pawn,1,*(float*)(in+0x84),s->last_mid);s->active=0;goto skip;}
 if(state==2){
  if(!s->active)goto skip;
  /* Collision resolution or other effects own any changed incoming velocity. */
  if(!jump2_near(*(float*)(in+0x84),s->last_mid)){jump2_stop(pawn,2,*(float*)(in+0x84),s->last_mid);s->active=0;goto skip;}
 }
 /* State 1 is already an accepted native jump. Slopes/steps can carry a
    nonzero Y velocity into it; leave that input intact for the native launch.
    Post checks that native code actually raised Y before enabling correction. */
 g_jump2_call.pawn=pawn;g_jump2_call.controller=controller;g_jump2_call.input=input;g_jump2_call.output=output;
 g_jump2_call.state=state;g_jump2_call.slot=i;g_jump2_call.valid=1;
 g_jump2_call.original_y=*(float*)(in+0x84);g_jump2_call.supported=in[0x31];
 g_jump2_call.dt=*(float*)(in+0x68);g_jump2_call.g=*(float*)(in+0x94);
 if(state==2){
  /* The previous step moved using mean velocity. Recover its end velocity for
     native acceleration, then convert the next result back to a mean below. */
  *(float*)(in+0x84)=s->last_mid+0.5f*s->last_g*s->last_dt;
  if(*(float*)(in+0x84)>0.0f)in[0x31]=0;
 }
 return; /* Own transaction until the matching post hook; others skip. */
 skip:g_jump2_lock=0;
}
static void CDECL jump2_post(DWORD pawn,DWORD controller,DWORD input,DWORD output){
 JUMP2_STATE *s;BYTE *in=(BYTE*)(ULONG_PTR)input;float *out=(float*)(ULONG_PTR)output;
 DWORD state;float endpoint,mid,g,dt;
 if(!g_jump2_lock||!g_jump2_call.valid||g_jump2_call.pawn!=pawn||g_jump2_call.controller!=controller||
    g_jump2_call.input!=input||g_jump2_call.output!=output)return;
 s=&g_jump2_states[g_jump2_call.slot];g=g_jump2_call.g;dt=g_jump2_call.dt;
 endpoint=out[1];state=*(DWORD*)(ULONG_PTR)(*(DWORD*)(ULONG_PTR)(controller+0x4c)+0xc);
 in[0x31]=(BYTE)g_jump2_call.supported;
 *(float*)(in+0x84)=g_jump2_call.original_y;
 if(state!=2){if(s->active)jump2_stop(pawn,3,endpoint,0);s->active=0;goto done;}
 if(g_jump2_call.state==1){
  float v=endpoint,n,h,ref_dt=1.0f/30.0f,decrement=-g*ref_dt;
  if(!(v>0&&v<=30&&v>g_jump2_call.original_y+0.002f)){
   jump2_stop(pawn,5,v,g_jump2_call.original_y);s->active=0;goto done;
  }
  /* Measured retail sequence: launch plus two transition steps with no gravity,
     then semi-implicit Euler. Reproduce its 30Hz peak without skipped frames. */
  n=(float)(DWORD)(v/decrement);
  h=ref_dt*((3.0f+n)*v-decrement*n*(n+1.0f)*0.5f);
  endpoint=jump2_sqrt(-2.0f*g*h);mid=endpoint+0.5f*g*dt;
  if(!(mid>0&&mid<=40)){s->active=0;goto done;}
  out[1]=mid;s->active=1;jump2_log(pawn,g_jump2_call.original_y,v,h,mid);
 }else{
  float expected=s->last_mid+0.5f*s->last_g*s->last_dt+g*dt;
  if(!jump2_near(endpoint,expected)){jump2_stop(pawn,4,endpoint,expected);s->active=0;goto done;}
  mid=endpoint-0.5f*g*dt;out[1]=mid;
 }
 s->last_mid=out[1];s->last_dt=dt;s->last_g=g;
 done:g_jump2_call.valid=0;g_jump2_lock=0;
}
