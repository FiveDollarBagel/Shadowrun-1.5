/* FIRE3 /199.21.9. Correct automatic-fire gaps, retaining native weapon rates.
 * Applies only to the exact retail minigun/SMG rate tuples, normal owner path,
 * held trigger, and native ready state. FIRE2's +0x490D70 ammo helper gate was
 * removed: live tracing showed that helper can be zero at HUD 150/0 while the
 * minigun still has a full loaded magazine. Native weapon code remains the
 * authority for whether a shot can actually be fired.
 */
static DWORD g_fire2_enabled,g_fire2_class_logs,g_fire2_spin_cont;
static volatile DWORD g_fire2_lock;
__declspec(naked) static int CDECL fire2_try_lock(void){__asm{
 xor eax,eax
 mov edx,1
 lock cmpxchg dword ptr [g_fire2_lock],edx
 sete al
 movzx eax,al
 ret
}}
typedef struct {
 DWORD weapon,identity,owner,definition,kind,seen_shot;
 float extra;
} FIRE2_STATE;
static FIRE2_STATE g_fire2_states[128];
static DWORD fire2_kind(DWORD def){DWORD *d=(DWORD*)(ULONG_PTR)def;
 if(!def||(d[0x36c/4]&3))return 0;
 if(d[0x370/4]==0x3e4ccccdUL&&d[0x374/4]==0x3d872b02UL&&
    d[0x378/4]==0xbd0f5c29UL&&d[0x37c/4]==0x3f800000UL)return 1;
 if(d[0x370/4]==0x3d889a02UL&&d[0x374/4]==0x3d889a02UL&&
    d[0x378/4]==0&&d[0x37c/4]==0)return 2;
 return 0;
}
static FIRE2_STATE *fire2_state(DWORD weapon,DWORD kind){
 DWORD i=((weapon>>4)^(weapon>>12))&127,j;FIRE2_STATE *s=0,*free_slot=0;BYTE *w=(BYTE*)(ULONG_PTR)weapon;
 DWORD identity=*(DWORD*)(w+4),owner=*(DWORD*)(w+0x44c),definition=*(DWORD*)(w+0x1c);
 /* Probe rather than overwrite another weapon's outstanding credit. Unknown
    shot events never allocate. A full active table falls back to native timing. */
 for(j=0;j<128;++j){FIRE2_STATE *p=&g_fire2_states[(i+j)&127];
  if(p->weapon==weapon){s=p;break;}
  if(!free_slot&&(!p->weapon||(!p->seen_shot&&p->extra==0.0f)))free_slot=p;
 }
 if(!s){if(!kind||!free_slot)return 0;s=free_slot;}
 if(s->weapon!=weapon||s->identity!=identity||s->owner!=owner||s->definition!=definition){
  mem_zero(s,sizeof(*s));s->weapon=weapon;s->identity=identity;s->owner=owner;s->definition=definition;
 }
 if(kind&&!s->kind){
  s->kind=kind;
  if(++g_fire2_class_logs<=32){char line[130],*p=line;p=m109_cat(p,"FIRE2 WEAPON ");p=m109_cat(p,kind==1?"minigun=":"smg=");p=m109_hex(p,weapon);*p=0;m109_atomic_line(line);}
 }
 return s;
}
static void fire2_tick_locked(DWORD weapon,DWORD def,DWORD owner,DWORD dtbits){
 BYTE *w=(BYTE*)(ULONG_PTR)weapon;FIRE2_STATE *s;DWORD kind,state;float *carry,remaining,interval,add;
 union {DWORD u;float f;} dt;dt.u=dtbits;
 if(!g_fire2_enabled||!owner||*(BYTE*)(ULONG_PTR)(owner+0x832))return;
 kind=fire2_kind(def);if(!kind)return;s=fire2_state(weapon,kind);if(!s)return;
 state=*(DWORD*)(w+0x78);carry=(float*)(w+0x43c);remaining=*(float*)(w+0x438);
 if(!w[0x426]||(state!=2&&state!=5)){
  /* Drop only credit we added when a burst ends, reloads, or changes state. */
  if(s->extra>0.0f){*carry=*carry>s->extra?*carry-s->extra:0.0f;}
  s->seen_shot=0;s->extra=0.0f;return;
 }
 if(remaining>0.0f){s->extra=0.0f;return;} /* Native code consumes credit below. */
 if(state!=2||remaining!=0.0f||!w[0x42c]||!s->seen_shot)return;
 interval=*(float*)(w+0x458);
 if(!(dt.f>0.0f&&dt.f<=0.05f&&*carry>=0.0f&&interval>0.0f&&interval<=0.2f))return;
 /* Preserve time spent waiting for the next fire request after cooldown reaches
    zero. Cap debt at one interval: no backlog of shots after a long stall. */
 add=interval-*carry;if(add>dt.f)add=dt.f;
 if(add>0.0f){*carry+=add;s->extra+=add;}
}
static void CDECL fire2_tick(DWORD weapon,DWORD def,DWORD owner,DWORD dtbits){
 if(!g_fire2_enabled||!fire2_try_lock())return;
 fire2_tick_locked(weapon,def,owner,dtbits);g_fire2_lock=0;
}
static void CDECL fire2_shot(DWORD weapon){FIRE2_STATE *s;BYTE *w=(BYTE*)(ULONG_PTR)weapon;
 if(!g_fire2_enabled||!fire2_try_lock())return;s=fire2_state(weapon,0);
 if(s&&s->kind&&w[0x426])s->seen_shot=1;
 g_fire2_lock=0;
}
static int CDECL fire2_spinning(DWORD weapon,DWORD def,DWORD owner){BYTE *w=(BYTE*)(ULONG_PTR)weapon;
 if(w[0x423])return 1;
 if(!g_fire2_enabled||!owner||*(BYTE*)(ULONG_PTR)(owner+0x832)||fire2_kind(def)!=1)return 0;
 return w[0x426]&&*(DWORD*)(w+0x78)==2;
}
__declspec(naked) static void fire2_spin_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push dword ptr [ebx+16]
 push ebp
 push esi
 call fire2_spinning
 add esp,12
 /* POPAD skips its saved-ESP slot. Retain the result there until the CMP. */
 mov dword ptr [ebx+12],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 cmp byte ptr [esp-24],0
 jmp dword ptr [g_fire2_spin_cont]
}}
