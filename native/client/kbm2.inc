/* HD58-KBM3: corrected native UI scene gate; based on KBM2. No HUD replacement yet.
 * Runs exclusively at the native mouse callback, on its caller's thread.
 * KBM10 equips through the retail request, never raw slot/model writes.
 * Addresses below are grounded in the supplied retail PE and KBM1 capture.
 */
typedef BYTE (__attribute__((thiscall)) *KBM2_THIS0)(void*);
typedef BYTE (__attribute__((thiscall)) *KBM2_THIS1)(void*,DWORD);
typedef BYTE (__attribute__((thiscall)) *KBM2_MAGIC)(void*,DWORD,DWORD,DWORD*);
typedef DWORD (STDCALL *KBM2_XINPUT)(DWORD,void*);
typedef HANDLE (STDCALL *KBM2_FOREGROUND)(void);
static KBM2_XINPUT g_kbm2_xinput;
static KBM2_FOREGROUND g_kbm2_foreground;
static DWORD g_kbm2_installed,g_kbm2_attempted,g_kbm2_cont,g_kbm2_ui_global;
static DWORD g_kbm2_keys[8]={84,49,114,69,5,54,67,71};
/* KBM10: Shift toggles these five native equipment bindings. Smoke also casts. */
static DWORD g_kbm9_equipment_keys[5]={52,0,51,0,50};
#include "kbm25_input.inc"
static const char *kbm9_equipment_names[5]={"Smoke","Glider","WiredReflexes","Smartlink","EnhancedVision"};
static const DWORD kbm2_ids[8]={2,6,3,5,1,0,1,0};
static const char *kbm2_names[8]={"TreeOfLife","Resurrect","Strangle","Gust","Teleport","Summon","AntiMagic","Grenade"};
static DWORD g_kbm2_down,g_kbm2_last_tick,g_kbm2_handle,g_kbm2_pawn_handle,g_kbm2_armed;
static DWORD g_kbm2_last_gate=0xffffffffUL;
#define KBM2_Q 128
typedef struct {DWORD tick,human,handle,gate,action,result,before[12],after[12];
 DWORD keys,edges,armed,ui650,session278,scene24,world_type;
 DWORD wheel_open,wheel_disabled,slot_entered,training_mode;
 DWORD round_phase,world_flags,mission_wheel_lock;} KBM2_ROW;
static KBM2_ROW g_kbm2_queue[KBM2_Q];
static DWORD g_kbm2_read,g_kbm2_write,g_kbm2_dropped,g_kbm2_flush_tick;

static void kbm2_enqueue(KBM2_ROW *r){
 if(!kbm1_try_lock())return;
 if(g_kbm2_write-g_kbm2_read<KBM2_Q)g_kbm2_queue[g_kbm2_write++%KBM2_Q]=*r;
 else ++g_kbm2_dropped;
 g_kbm1_lock=0;
}
static DWORD kbm2_read_config(const char *key,DWORD fallback){
 char b[24];DWORD i,n=0;
 if(!pGetPrivateProfileStringA)return fallback;
 pGetPrivateProfileStringA("KBM2",key,"",b,sizeof(b),".\\shadowrun_kbm.ini");
 if(!b[0])return fallback;
 for(i=0;b[i];++i){if(b[i]<'0'||b[i]>'9'||i>=3)return 0;n=n*10+(b[i]-'0');}
 return n;
}
/* KBM9: friendly key names, also accepts legacy decimal VK values. Avoid
 * binding modifiers or F9/F10 (legacy diagnostics). Keyboard keys can overlap
 * native Shadowrun binds; users must intentionally resolve that conflict. */
static int kbm9_ci_eq(const char *a,const char *b){
 DWORD i=0;char x,y;
 do{x=a[i];y=b[i];if(x>='a'&&x<='z')x-=32;if(y>='a'&&y<='z')y-=32;
  if(x!=y)return 0;++i;}while(x);return 1;
}
static DWORD kbm9_parse_key(const char *s){
 DWORD i,v=0,n=0;
 static const struct {const char *name;DWORD key;} extra[]={
  {"Mouse4",0x05},{"Mouse5",0x06},{"M4",0x05},{"M5",0x06},
  {"XButton1",0x05},{"XButton2",0x06},
  {"Space",0x20},{"Tab",0x09},{"Backspace",0x08},
  {"Insert",0x2d},{"Delete",0x2e},{"Home",0x24},{"End",0x23},
  {"PageUp",0x21},{"PageDown",0x22},{"Up",0x26},{"Down",0x28},{"Left",0x25},{"Right",0x27},
  {"Numpad0",0x60},{"Numpad1",0x61},{"Numpad2",0x62},{"Numpad3",0x63},{"Numpad4",0x64},
  {"Numpad5",0x65},{"Numpad6",0x66},{"Numpad7",0x67},{"Numpad8",0x68},{"Numpad9",0x69},
  {"Minus",0xbd},{"Equals",0xbb},{"Comma",0xbc},{"Period",0xbe},
  {"Slash",0xbf},{"Semicolon",0xba},{"Quote",0xde},{"Backslash",0xdc},
  {"LeftBracket",0xdb},{"RightBracket",0xdd},{"Tilde",0xc0}
 };
 if(!s||!s[0])return 0;
 if(kbm9_ci_eq(s,"None")||kbm9_ci_eq(s,"Unbound")||kbm9_ci_eq(s,"Disabled")||kbm9_ci_eq(s,"0"))return 0;
 if(!s[1]){
  if(s[0]>='A'&&s[0]<='Z')return (DWORD)s[0];
  if(s[0]>='a'&&s[0]<='z')return (DWORD)(s[0]-32);
  if(s[0]>='1'&&s[0]<='9')return (DWORD)s[0];
 }
 if(s[0]=='F'||s[0]=='f'){
  for(i=1;s[i];++i){if(s[i]<'0'||s[i]>'9'||i>=3)return 0xffffffffUL;n=n*10+s[i]-'0';}
  if(i>1&&n>=1&&n<=24)return 111+n;
 }
 for(i=0;i<sizeof(extra)/sizeof(extra[0]);++i)if(kbm9_ci_eq(s,extra[i].name))return extra[i].key;
 /* Backwards compatibility: existing 112..119 values remain F1..F8. */
 for(i=0;s[i];++i){if(s[i]<'0'||s[i]>'9'||i>=3)return 0xffffffffUL;v=v*10+s[i]-'0';}
 return i>1?v:0xffffffffUL;
}
static int kbm2_valid_key(DWORD v){
 return !v||(v>='A'&&v<='Z')||(v>='0'&&v<='9')||
  (v>=112&&v<=119)||(v>=122&&v<=135)||
  (v>=0x60&&v<=0x69)||v==0x05||v==0x06||v==0x20||v==0x09||v==0x08||
  (v>=0x21&&v<=0x28)||v==0x2d||v==0x2e||(v>=0xba&&v<=0xc0)||
  (v>=0xdb&&v<=0xde);
}
static DWORD kbm9_read_key(const char *name,DWORD fallback){
 char b[40];DWORD n;
 if(!pGetPrivateProfileStringA)return fallback;
 pGetPrivateProfileStringA("KBM2",name,"",b,sizeof(b),".\\shadowrun_kbm.ini");
 if(!b[0])return fallback;
 n=kbm9_parse_key(b);return n;
}
static DWORD kbm9_hud_key(DWORD index){
 return index<8?g_kbm2_keys[index]:index<13?g_kbm9_equipment_keys[index-8]:0;
}
/* The native HUD label needs a wide string, not the raw Windows VK integer. */
static void kbm9_key_label(DWORD v,WORD *label){
 DWORD i=0,n,j;const char *name=0;
 if(!v){label[0]=0;return;}
 if((v>='A'&&v<='Z')||(v>='0'&&v<='9')){label[0]=(WORD)v;label[1]=0;return;}
 if((v>=112&&v<=119)||(v>=122&&v<=135)){
  n=v-111;label[i++]='F';if(n>=10)label[i++]=(WORD)('0'+n/10);
  label[i++]=(WORD)('0'+n%10);label[i]=0;return;
 }
 if(v>=0x60&&v<=0x69){label[0]='N';label[1]='P';label[2]=(WORD)('0'+v-0x60);label[3]=0;return;}
 switch(v){
  case 0x05:name="M4";break;case 0x06:name="M5";break;
  case 0x20:name="SPC";break;case 0x09:name="TAB";break;
  case 0x08:name="BKSP";break;case 0x2d:name="INS";break;case 0x2e:name="DEL";break;
  case 0x24:name="HOME";break;case 0x23:name="END";break;
  case 0x21:name="PGUP";break;case 0x22:name="PGDN";break;
  case 0x26:name="UP";break;case 0x28:name="DN";break;
  case 0x25:name="LT";break;case 0x27:name="RT";break;
  case 0xbd:name="-";break;case 0xbb:name="=";break;
  case 0xbc:name=",";break;case 0xbe:name=".";break;
  case 0xbf:name="/";break;case 0xba:name=";";break;
  case 0xde:name="'";break;case 0xdc:name="\\";break;
  case 0xdb:name="[";break;case 0xdd:name="]";break;case 0xc0:name="`";break;
 }
 if(!name){label[0]='?';label[1]=0;return;}
 for(j=0;name[j]&&j<14;++j)label[j]=(WORD)(BYTE)name[j];label[j]=0;
}
static DWORD kbm2_down_mask(void){
 DWORD i,bits=0;for(i=0;i<13;++i)if(k25_down(i))bits|=1UL<<i;return bits;
}
static int kbm2_native_method(DWORD fn){return fn>=g_kbm1_base+0x1000&&fn<g_kbm1_base+0xaf0000;}
/* The saved Default PC / Gamepad preference is the sole UI mode choice. */
static DWORD kbm2_device_gate(DWORD manager){
 (void)manager;return k25_mode();
}
/* Gate codes are intentionally evidence-based rather than inferred input-mode
 * enums. The old KBM1 mode_raw global is a language selector, NOT input mode. */
enum { TK_NORMAL, TK_LESSON, TK_BOT, TK_PENDING, TK_IDLE, TK_ASSIGNMENT };
static int tk_training_world(void);
static DWORD tk_training_mode(void);
static DWORD kbm2_game_gate_input(DWORD human,DWORD *pawn_out,DWORD *owner_out,DWORD full,DWORD wheel_mode,BOOL require_wheel_rule){
 DWORD manager,ui,session,world,vtable,fn,view,pawn,owner,root,scene;
 if(!kbm1_is_human(human))return 1;
 manager=kbm1_u32(g_kbm1_base+0xe79680);
 if(!guide72_range(manager,0x94,0)||kbm1_u32(manager)!=g_kbm1_base+0xb39fc4)return 2;
 if((DWORD)(ULONG_PTR)g_kbm2_foreground()!=kbm1_u32(manager+0x50))return 3;
 ui=kbm1_u32(g_kbm1_base+0xe77b7c);session=kbm1_u32(g_kbm1_base+0xe79fd8);
 if(!guide72_range(ui,0x651,0))return 16;
 if(!guide72_range(session,0x279,0))return 17;
 if(*(BYTE*)(ULONG_PTR)(session+0x278))return 18;
 /* KBM3: mirror 7c5398..7c53c9, including its scene exception.
  * +650 alone is NOT a blocked-input predicate. For this mouse=true path,
  * native code permits it when root+68 exists and scene+24 is zero. */
 if(*(BYTE*)(ULONG_PTR)(ui+0x650)){
  root=kbm1_u32(g_kbm1_base+0xdb63d8);
  if(!guide72_range(root,0x6c,0))return 19;
  scene=kbm1_u32(root+0x68);
  if(!guide72_range(scene,0x25,0))return 20;
  if(*(BYTE*)(ULONG_PTR)(scene+0x24))return 21;
 }
 /* Retail slot activation tests whether the wheel is open (+67c).
  * The adjacent byte prevents opening that wheel. A scripted lesson can
  * lock it while requiring an equipped slot to be used. */
 if(*(BYTE*)(ULONG_PTR)(human+0x67c)&&wheel_mode!=TK_ASSIGNMENT)return 7;
 if(*(BYTE*)(ULONG_PTR)(human+0x67d)&&wheel_mode!=TK_BOT&&wheel_mode!=TK_LESSON&&
    !(wheel_mode==TK_IDLE&&tk_training_world()))return 7;
 view=kbm1_resolve(kbm1_u32(human+0x690),0x464);
 if(!view||!*(BYTE*)(ULONG_PTR)(view+0x14)||kbm1_u32(view+0x460)!=kbm1_u32(human+4))return 8;
 pawn=kbm1_resolve(kbm1_u32(human+0x11c),0xf98);if(!pawn)return 9;
 owner=kbm1_resolve(kbm1_u32(pawn+0x1c),0xa8);if(!owner)return 9;
 *pawn_out=pawn;*owner_out=owner;
 if(!full)return 0;
 world=kbm1_u32(g_kbm1_base+0xe7905c);
 if(!guide72_range(world,0x38e,0))return 10;
 if(*(BYTE*)(ULONG_PTR)(world+0x38c)||*(BYTE*)(ULONG_PTR)(world+0x38d))return 10;
 vtable=kbm1_u32(world);if(!guide72_range(vtable,0x250,0))return 10;
 fn=kbm1_u32(vtable+0xa8);if(!kbm2_native_method(fn))return 10;
 if(!((KBM2_THIS1)(ULONG_PTR)fn)((void*)(ULONG_PTR)world,0))return 10;
 /* The native wheel open/close handlers (7c4dee, 7c7b33) consult +24c.
  * The slot dispatcher at 79bedc checks round and pawn eligibility instead.
  * A training bot match can disable the wheel while granting abilities. */
 if(require_wheel_rule){
  fn=kbm1_u32(vtable+0x24c);if(!kbm2_native_method(fn))return 10;
  if(!((KBM2_THIS1)(ULONG_PTR)fn)((void*)(ULONG_PTR)world,human))return 10;
 }
 if(((KBM2_THIS0)(ULONG_PTR)(g_kbm1_base+0x37e2a0))((void*)(ULONG_PTR)human))return 11;
 *pawn_out=pawn;*owner_out=owner;return 0;
}
static DWORD kbm2_game_gate(DWORD human,DWORD *pawn_out,DWORD *owner_out,DWORD full){
 return kbm2_game_gate_input(human,pawn_out,owner_out,full,TK_NORMAL,1);
}
static void kbm3_trace_state(KBM2_ROW *row,DWORD down,DWORD rising){
 DWORD ui,session,root,scene;
 DWORD world=kbm1_u32(g_kbm1_base+0xe7905c);
 if(rising&&guide72_range(world,4,0))row->world_type=kbm1_u32(world)-g_kbm1_base;
 if(rising&&(row->training_mode!=TK_NORMAL||row->world_type==0xb5b434)&&kbm1_is_human(row->human)){
  row->wheel_open=*(BYTE*)(ULONG_PTR)(row->human+0x67c);
  row->wheel_disabled=*(BYTE*)(ULONG_PTR)(row->human+0x67d);
 }
 if(rising&&row->training_mode==TK_BOT&&guide72_range(world,0x38e,0)){
  DWORD mission=kbm1_resolve(kbm1_u32(world+0x210),0x1f2);
  row->round_phase=kbm1_u32(world+0xa8);
  row->world_flags=*(BYTE*)(ULONG_PTR)(world+0x38c)|((DWORD)*(BYTE*)(ULONG_PTR)(world+0x38d)<<8);
  row->mission_wheel_lock=mission?*(BYTE*)(ULONG_PTR)(mission+0x1f1):0xffffffffUL;
 }
 row->keys=down;row->edges=rising;row->armed=g_kbm2_armed;
 row->ui650=row->session278=row->scene24=0xffffffffUL;
 ui=kbm1_u32(g_kbm1_base+0xe77b7c);session=kbm1_u32(g_kbm1_base+0xe79fd8);
 if(guide72_range(ui,0x651,0))row->ui650=*(BYTE*)(ULONG_PTR)(ui+0x650);
 if(guide72_range(session,0x279,0))row->session278=*(BYTE*)(ULONG_PTR)(session+0x278);
 root=kbm1_u32(g_kbm1_base+0xdb63d8);
 if(guide72_range(root,0x6c,0)){
  scene=kbm1_u32(root+0x68);if(guide72_range(scene,0x25,0))row->scene24=*(BYTE*)(ULONG_PTR)(scene+0x24);
 }
}

/* Native 77bf20(this Human, slot, tech, magic, throwable) emits the same
 * equipment request as the radial menu. No model, essence or network edits. */
typedef void (__attribute__((thiscall)) *KBM10_EQUIP)(void*,DWORD,DWORD,DWORD,DWORD);
static DWORD g_kbm10_pending_human,g_kbm10_pending_identity,g_kbm10_pending_pawn,g_kbm10_pending_tick;
static DWORD g_kbm10_pending_slot,g_kbm10_pending_tech,g_kbm10_pending_magic,g_kbm10_radial_cont;
static int kbm10_eligible(DWORD tech,DWORD magic,DWORD throwable){
 return throwable==0xffffffffUL&&((tech==0xffffffffUL&&magic==4)||
   (magic==0xffffffffUL&&(tech==19||tech==11||tech==14||tech==16)));
}
/* KBM11: identify the local keyboard player independently of menu visibility.
 * Assignment blocking must also apply in the buy menu (game gate 21).
 * Require the same live HUD/player relationship and saved PC setting. */
static DWORD CDECL kbm11_local_keyboard(DWORD human){
 DWORD manager,view;
 if(!g_kbm2_installed||!kbm1_is_human(human))return 0;
 manager=kbm1_u32(g_kbm1_base+0xe79680);
 if(!guide72_range(manager,0x94,0)||kbm1_u32(manager)!=g_kbm1_base+0xb39fc4)return 0;
 if((DWORD)(ULONG_PTR)g_kbm2_foreground()!=kbm1_u32(manager+0x50))return 0;
 view=kbm1_resolve(kbm1_u32(human+0x690),0x464);
 if(!view||!*(BYTE*)(ULONG_PTR)(view+0x14)||kbm1_u32(view+0x460)!=kbm1_u32(human+4))return 0;
 return kbm2_device_gate(manager)==0;
}
#include "tutorial_keys.inc"
static DWORD CDECL tk_block_slot(DWORD human){
 if(g_tk_dispatch_human && human==g_tk_dispatch_human){
  g_tk_slot_entered=1;
  return 0;
 }
 return kbm11_local_keyboard(human);
}
static DWORD CDECL kbm10_block_radial(DWORD human){
 if(g_tk_dispatch_human&&human==g_tk_dispatch_human)return 0;
 return kbm11_local_keyboard(human);
}
/* These are all retail UI/default-grenade callers of the native request.
 * Our Shift/cleanup requests do not originate at these sites. Network receive
 * and authoritative equipment application are deliberately not hooked. */
static DWORD CDECL kbm11_block_request(DWORD human,DWORD caller){
 static const DWORD callers[]={0x359606,0x3c5050,0x3c507f,0x3c509b,0x3c50e7,0x3c5103,0x3c5130,
  0x50f16b,0x52387e,0x523adf,0x523c2a};
 DWORD i;for(i=0;i<sizeof(callers)/sizeof(callers[0]);++i)
  if(caller==g_kbm1_base+callers[i])return !tk_preserve_assignments()&&kbm11_local_keyboard(human);
 return 0;
}
static DWORD g_kbm11_request_cont,g_kbm11_activate_cont;
__declspec(naked) static void kbm11_request_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push dword ptr [ebx+36]
 push dword ptr [ebx+24]
 call kbm11_block_request
 add esp,8
 test eax,eax
 jz original
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 ret 16
original:
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 mov eax,dword ptr [esp+16]
 mov edx,dword ptr [esp+12]
 jmp dword ptr [g_kbm11_request_cont]
}}
/* 77ebe0 has precisely three retail callers: the old slot activation keys. */
__declspec(naked) static void kbm11_activate_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push dword ptr [ebx+24]
 call tk_block_slot
 add esp,4
 test eax,eax
 jz original
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 ret 4
original:
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 sub esp,20
 push esi
 mov esi,ecx
 jmp dword ptr [g_kbm11_activate_cont]
}}
__declspec(naked) static void kbm10_radial_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push dword ptr [ebx+24]
 call kbm10_block_radial
 add esp,4
 test eax,eax
 jz original
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 ret 4
original:
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 sub esp,8
 push esi
 mov esi,ecx
 jmp dword ptr [g_kbm10_radial_cont]
}}
static DWORD kbm10_toggle(DWORD human,DWORD index,DWORD now){
 static const DWORD ids[5]={4,11,19,16,14};
 DWORD tech,magic,i,slot=0xffffffffUL,empty=0xffffffffUL,legacy=0xffffffffUL,t,m,q,owned;
 if(index<8||index>=13)return 23;
 tech=index==8?0xffffffffUL:ids[index-8];magic=index==8?4:0xffffffffUL;
 if(g_kbm10_pending_human==human&&g_kbm10_pending_identity==kbm1_u32(human+4)&&
    g_kbm10_pending_pawn==kbm1_u32(human+0x11c)){
  i=human+0x338+g_kbm10_pending_slot*16;
  if(kbm1_u32(i)==g_kbm10_pending_tech&&kbm1_u32(i+4)==g_kbm10_pending_magic&&kbm1_u32(i+8)==0xffffffffUL)
   g_kbm10_pending_human=0;
  else if(now-g_kbm10_pending_tick<1000)return 24; /* wait for native acknowledgement */
 }
 for(i=0;i<3;++i){
  t=kbm1_u32(human+0x338+i*16);m=kbm1_u32(human+0x33c+i*16);q=kbm1_u32(human+0x340+i*16);
  if(t==tech&&m==magic&&q==0xffffffffUL)slot=i;
  if(t==0xffffffffUL&&m==0xffffffffUL&&q==0xffffffffUL&&empty==0xffffffffUL)empty=i;
  else if(!kbm10_eligible(t,m,q)&&legacy==0xffffffffUL)legacy=i;
 }
 if(slot!=0xffffffffUL)tech=magic=0xffffffffUL;
 else{
  owned=((KBM2_THIS1)(ULONG_PTR)(g_kbm1_base+(index==8?0x37d060:0x37d040)))((void*)(ULONG_PTR)human,ids[index-8]);
  if(!owned)return 25;
  slot=empty!=0xffffffffUL?empty:legacy;if(slot==0xffffffffUL)return 26;
 }
 /* No silent replacement of another eligible passive when all three are full. */
 ((KBM10_EQUIP)(ULONG_PTR)(g_kbm1_base+0x37bf20))((void*)(ULONG_PTR)human,slot,tech,magic,0xffffffffUL);
 g_kbm10_pending_human=human;g_kbm10_pending_identity=kbm1_u32(human+4);g_kbm10_pending_pawn=kbm1_u32(human+0x11c);
 g_kbm10_pending_tick=now;g_kbm10_pending_slot=slot;g_kbm10_pending_tech=tech;g_kbm10_pending_magic=magic;
 return 0;
}

/* Match the retail slot-key path: require real equipment, retain the native
 * ability/slot eligibility checks, then call the same tech activation method.
 * It owns its cooldown, active state, animations and native request behavior. */
typedef BYTE (__attribute__((thiscall)) *KBM11_TECH)(void*,DWORD,DWORD);
static DWORD kbm11_activate(DWORD human,DWORD pawn,DWORD owner,DWORD index,DWORD *result){
 static const DWORD ids[4]={11,19,16,14};DWORD i,t;
 if(index<9||index>12)return 27;t=ids[index-9];
 for(i=0;i<3;++i)if(kbm1_u32(human+0x338+i*16)==t&&
   kbm1_u32(human+0x33c+i*16)==0xffffffffUL&&kbm1_u32(human+0x340+i*16)==0xffffffffUL)break;
 if(i==3)return 27; /* owned is not equipped; wait for native acknowledgement */
 if(!((KBM2_THIS1)(ULONG_PTR)(g_kbm1_base+0x3a9760))((void*)(ULONG_PTR)pawn,11)||
    !((KBM2_THIS1)(ULONG_PTR)(g_kbm1_base+0x3a9760))((void*)(ULONG_PTR)pawn,12+i))return 28;
 *result=((KBM11_TECH)(ULONG_PTR)(g_kbm1_base+0x3d8410))((void*)(ULONG_PTR)pawn,owner,t);
 return 0;
}
/* KBM31: retail slot activation (79B75E..79B794, 79BEDC..79C036)
 * requires world +90 false, +AC true and pawn action 11 enabled. The
 * direct cast callees do not enforce these caller-side restrictions.
 * Check only activation: Alt equipment requests retain their existing path.
 * There is no slot index for an unslotted direct magic/throwable binding;
 * equipped tech retains the additional 12+slot check in kbm11_activate.
 */
static DWORD kbm31_activation_gate(DWORD pawn){
 DWORD world=kbm1_u32(g_kbm1_base+0xe7905c),vt,fn;
 if(!guide72_range(world,4,0))return 29;
 vt=kbm1_u32(world);if(!guide72_range(vt,0xb0,0))return 29;
 fn=kbm1_u32(vt+0x90);if(!kbm2_native_method(fn))return 29;
 if(((KBM2_THIS0)(ULONG_PTR)fn)((void*)(ULONG_PTR)world))return 29;
 fn=kbm1_u32(vt+0xac);if(!kbm2_native_method(fn))return 29;
 if(!((KBM2_THIS0)(ULONG_PTR)fn)((void*)(ULONG_PTR)world))return 29;
 if(!((KBM2_THIS1)(ULONG_PTR)(g_kbm1_base+0x3a9760))((void*)(ULONG_PTR)pawn,11))return 28;
 return 0;
}
static DWORD g_kbm11_cleanup_identity,g_kbm11_cleanup_pawn,g_kbm11_cleanup_tick;
static void kbm11_cleanup(DWORD human,DWORD now){
 DWORD i,t,m,q,mode,pawn=0,owner=0;KBM2_ROW row;
 if(g_kbm11_cleanup_identity!=kbm1_u32(human+4)||g_kbm11_cleanup_pawn!=kbm1_u32(human+0x11c)){
  g_kbm11_cleanup_identity=kbm1_u32(human+4);g_kbm11_cleanup_pawn=kbm1_u32(human+0x11c);
  g_kbm11_cleanup_tick=now;return;
 }
 if(now-g_kbm11_cleanup_tick<500)return;g_kbm11_cleanup_tick=now;
 mode=tk_training_mode();
 if(mode==TK_LESSON||mode==TK_PENDING)return; /* Preserve scripted slots during lesson loading. */
 /* Do not race a Shift request that is awaiting the game's acknowledgement. */
 if(g_kbm10_pending_human==human&&g_kbm10_pending_identity==kbm1_u32(human+4)&&
    g_kbm10_pending_pawn==kbm1_u32(human+0x11c)&&now-g_kbm10_pending_tick<1000)return;
 if(kbm2_game_gate_input(human,&pawn,&owner,1,mode,1)||!kbm11_local_keyboard(human))return;
 for(i=0;i<3;++i){
  t=kbm1_u32(human+0x338+i*16);m=kbm1_u32(human+0x33c+i*16);q=kbm1_u32(human+0x340+i*16);
  if((t!=0xffffffffUL||m!=0xffffffffUL||q!=0xffffffffUL)&&!kbm10_eligible(t,m,q))break;
 }
 if(i==3)return;
 mem_zero(&row,sizeof(row));row.tick=now;row.human=human;row.handle=kbm1_u32(human+4);row.action=13;row.result=1;
 for(t=0;t<12;++t)row.before[t]=kbm1_u32(human+0x338+t*4);
 ((KBM10_EQUIP)(ULONG_PTR)(g_kbm1_base+0x37bf20))((void*)(ULONG_PTR)human,i,0xffffffffUL,0xffffffffUL,0xffffffffUL);
 g_kbm10_pending_human=human;g_kbm10_pending_identity=kbm1_u32(human+4);g_kbm10_pending_pawn=kbm1_u32(human+0x11c);
 g_kbm10_pending_tick=now;g_kbm10_pending_slot=i;g_kbm10_pending_tech=g_kbm10_pending_magic=0xffffffffUL;
 for(t=0;t<12;++t)row.after[t]=kbm1_u32(human+0x338+t*4);kbm2_enqueue(&row);
}

static void CDECL kbm2_poll(DWORD *saved){
 DWORD human=saved[6],now,down,rising,gate,pawn=0,owner=0,i,manager,vec[3],identity,pawn_handle,shift;
 DWORD lesson_edge,mode,wheel_mode,equip_edge,open,chapter=0;
 KBM2_ROW row;
 if(!g_kbm2_installed||saved[9]!=g_kbm1_base+0x36db23||(saved[12]&255)!=1)return;
 score_sample(human,0);
 ga1_observe(human);
 now=pGetTickCount();down=kbm2_down_mask();rising=down&~g_kbm2_down;g_kbm2_down=down;
 shift=k25_down(13);equip_edge=shift&&!g_tk_equip_down;g_tk_equip_down=shift;
 /* CI1: retain sampling and release-before-rearm while native chat owns input.
  * Legacy assignment suppression elsewhere in KBM20 remains installed. */
 cl_check_open();
 if(g_cl_installed&&g_cl_state){g_kbm2_armed=0;g_kbm2_last_tick=now;return;}
 /* Never carry a press across loading, loss of callbacks, respawn or actor reuse. */
 if(now-g_kbm2_last_tick>250)g_kbm2_armed=0;
 g_kbm2_last_tick=now;
 identity=kbm1_is_human(human)?kbm1_u32(human+4):0;
 pawn_handle=identity?kbm1_u32(human+0x11c):0;
 if(identity!=g_kbm2_handle||pawn_handle!=g_kbm2_pawn_handle)g_kbm2_armed=0;
 g_kbm2_handle=identity;g_kbm2_pawn_handle=pawn_handle;
 open=identity&&*(BYTE*)(ULONG_PTR)(human+0x67c);
 mode=(rising||open||equip_edge)?tk_training_selection(&chapter):TK_IDLE;
 if(mode==TK_LESSON&&(open||equip_edge)){
  tk_assignment_input(human,open,equip_edge,down,shift);return;
 }
 g_tk_digits_down=7;
 lesson_edge=mode==TK_LESSON&&!shift&&g_kbm2_armed&&tk_slot_key(human,rising,chapter);
 wheel_mode=mode;
 if(mode==TK_LESSON&&(shift||!tk_slot_key(human,down,chapter)))wheel_mode=TK_NORMAL;
 gate=kbm2_game_gate_input(human,&pawn,&owner,rising&&g_kbm2_armed&&!lesson_edge&&mode!=TK_PENDING,wheel_mode,mode!=TK_BOT);
 if(!gate&&mode==TK_PENDING)gate=31; /* Wait for the active training map to resolve. */
 if(!gate&&(pGetAsyncKeyState(0x5b)&0x8000||pGetAsyncKeyState(0x5c)&0x8000))gate=12;
 if(gate!=g_kbm2_last_gate||(rising&&(gate||!g_kbm2_armed))){
  mem_zero(&row,sizeof(row));row.tick=now;row.human=human;row.handle=identity;row.gate=gate;row.action=0xffffffffUL;row.result=0xffffffffUL;
  if(rising&&!(rising&(rising-1))&&(gate||!g_kbm2_armed)){
   for(i=0;i<13&&!(rising&(1UL<<i));++i){}row.action=i;
   if(!gate)row.gate=22; /* Waiting for release before arming. */
  }
  row.training_mode=mode;kbm3_trace_state(&row,down,rising);
  kbm2_enqueue(&row);g_kbm2_last_gate=gate;
 }
 if(gate){g_kbm2_armed=0;return;}
 if(!down)kbm11_cleanup(human,now);
 if(!g_kbm2_armed){if(!down)g_kbm2_armed=1;return;}
 if(!rising)return;
 mem_zero(&row,sizeof(row));row.tick=now;row.human=human;row.handle=identity;
 row.training_mode=mode;kbm3_trace_state(&row,down,rising);
 row.action=0xffffffffUL;row.result=0xffffffffUL;
 if(rising&(rising-1)){row.gate=13;kbm2_enqueue(&row);return;}
 for(i=0;i<13&&!(rising&(1UL<<i));++i){}row.action=i;
 manager=kbm1_u32(g_kbm1_base+0xe79680);gate=kbm2_device_gate(manager);
 if(gate){row.gate=gate;kbm2_enqueue(&row);g_kbm2_armed=0;return;}
 if(lesson_edge){
  row.gate=tk_press(human,row.action,&row.result,&row.slot_entered);kbm2_enqueue(&row);return;
 }
 if(shift&&row.action>=8){
  for(i=0;i<12;++i)row.before[i]=kbm1_u32(human+0x338+i*4);
  row.gate=kbm10_toggle(human,row.action,now);row.result=row.gate?0:1;
  for(i=0;i<12;++i)row.after[i]=kbm1_u32(human+0x338+i*4);
  kbm2_enqueue(&row);return;
 }
 gate=kbm31_activation_gate(pawn);
 if(gate){row.gate=gate;kbm2_enqueue(&row);g_kbm2_armed=0;return;}
 if(row.action>8){
  for(i=0;i<12;++i)row.before[i]=kbm1_u32(human+0x338+i*4);
  row.gate=kbm11_activate(human,pawn,owner,row.action,&row.result);
  for(i=0;i<12;++i)row.after[i]=kbm1_u32(human+0x338+i*4);
  kbm2_enqueue(&row);return;
 }
 /* KBM30: direct keys follow retail 77EBE0, not the wheel's shared repeat
  * timer. Caller action locks are checked above; native routines retain
  * their own ability eligibility/cooldowns.
  * Rising-edge sampling already prevents held keys from repeating. */
 for(i=0;i<12;++i)row.before[i]=kbm1_u32(human+0x338+i*4);
 i=row.action;
 if(i<6||i==8){
  vec[0]=vec[1]=vec[2]=kbm1_u32(g_kbm1_base+0xb1b990);
  row.result=((KBM2_MAGIC)(ULONG_PTR)(g_kbm1_base+0x3d8700))((void*)(ULONG_PTR)pawn,owner,i==8?4:kbm2_ids[i],vec);
 }else row.result=((KBM2_THIS1)(ULONG_PTR)(g_kbm1_base+0x542bc0))((void*)(ULONG_PTR)pawn,kbm2_ids[i]);
 for(i=0;i<12;++i)row.after[i]=kbm1_u32(human+0x338+i*4);
 kbm2_enqueue(&row);
}
__declspec(naked) static void kbm2_mouse_wrap(void){__asm{
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push ebx
 call kbm2_poll
 add esp,4
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 mov eax,dword ptr [g_kbm2_ui_global]
 mov eax,dword ptr [eax]
 sub esp,8
 jmp dword ptr [g_kbm2_cont]
}}
static void kbm2_flush(void){
 KBM2_ROW rows[8];DWORD i,j,n=0,now,dropped;char line[880],*p;
 if(!g_kbm2_installed||!pGetTickCount)return;
 now=pGetTickCount();if(now-g_kbm2_flush_tick<250||!kbm1_try_lock())return;
 g_kbm2_flush_tick=now;
 while(n<8&&g_kbm2_read!=g_kbm2_write)rows[n++]=g_kbm2_queue[g_kbm2_read++%KBM2_Q];
 dropped=g_kbm2_dropped;g_kbm2_dropped=0;g_kbm1_lock=0;
 for(i=0;i<n;++i){KBM2_ROW *r=&rows[i];
  static BYTE key_logs[4][13];
  if(r->edges&&r->action<13&&r->training_mode<=TK_PENDING&&
     (r->training_mode!=TK_NORMAL||r->world_type==0xb5b434)&&key_logs[r->training_mode][r->action]<8){
   ++key_logs[r->training_mode][r->action];
   p=m109_cat(line,"TK4 PRESS");p=fire1_num(p," mode=",r->training_mode);p=fire1_num(p," action=",r->action);
   p=fire1_num(p," gate=",r->gate);p=fire1_num(p," wheel_open=",r->wheel_open);
   p=fire1_num(p," wheel_disabled=",r->wheel_disabled);p=fire1_num(p," slot_entered=",r->slot_entered);
   p=jump1_hexfield(p," result=",r->result);p=jump1_hexfield(p," world_rva=",r->world_type);
   if(r->training_mode==TK_BOT){
    p=fire1_num(p," round_phase=",r->round_phase);
    p=jump1_hexfield(p," world_flags=",r->world_flags);
    p=jump1_hexfield(p," mission_wheel_lock=",r->mission_wheel_lock);
   }
   *p=0;m109_atomic_line(line);
  }
  p=m109_cat(line,"KBM11 ");p=m109_cat(p,r->action<8?kbm2_names[r->action]:r->action<13?kbm9_equipment_names[r->action-8]:r->action==13?"LEGACY_CLEAR":"INPUT");
  p=fire1_num(p," ms=",r->tick);p=jump1_hexfield(p," human=",r->human);p=jump1_hexfield(p," handle=",r->handle);
  p=fire1_num(p," gate=",r->gate);p=jump1_hexfield(p," result=",r->result);
  p=jump1_hexfield(p," keys=",r->keys);p=jump1_hexfield(p," edges=",r->edges);p=fire1_num(p," armed=",r->armed);
  p=jump1_hexfield(p," ui650=",r->ui650);p=jump1_hexfield(p," session278=",r->session278);p=jump1_hexfield(p," scene24=",r->scene24);
  if(r->action<14&&!r->gate){
   p=m109_cat(p," before=");for(j=0;j<12;++j){if(j)p=m109_cat(p,j%4?",":"/");p=m109_hex(p,r->before[j]);}
   p=m109_cat(p," after=");for(j=0;j<12;++j){if(j)p=m109_cat(p,j%4?",":"/");p=m109_hex(p,r->after[j]);}
  }
  *p=0;m109_atomic_line(line);
 }
 if(dropped){p=m109_cat(line,"KBM3 TRACE_DROPPED ");p=fire1_num(p,"count=",dropped);*p=0;m109_atomic_line(line);}
}
static void kbm2_install(void){
 DWORD base=ct_title_base(),nt,i,j;HMODULE user;BYTE expected[8],patch[8],radial[6],request[8],activate[6];char line[160],*p;
 static const BYTE activate_sig[6]={0x83,0xec,0x14,0x56,0x8b,0xf1};
 static const BYTE tech_sig[11]={0x57,0x8b,0xf9,0xf3,0x0f,0x10,0x87,0xd0,0x0c,0x00,0x00};
 static const BYTE radial_sig[6]={0x83,0xec,0x08,0x56,0x8b,0xf1};
 static const BYTE equip_sig[8]={0x8b,0x44,0x24,0x10,0x8b,0x54,0x24,0x0c};
 static const BYTE death_sig[9]={0x83,0xec,0x08,0x8b,0x81,0x1c,0x01,0x00,0x00};
 if(g_kbm2_attempted||!base)return;g_kbm2_attempted=1;
 if(!pGetPrivateProfileStringA)init_kernel();

 user=find_module("user32.dll");
 if(user){
  if(!pGetAsyncKeyState)pGetAsyncKeyState=(PFN_GetAsyncKeyState)pe_getproc(user,"GetAsyncKeyState");
  g_kbm2_foreground=(KBM2_FOREGROUND)pe_getproc(user,"GetForegroundWindow");
 }
 if(!pVirtualProtect||!g_guide72_flush||!pGetTickCount||!pGetAsyncKeyState||!g_kbm2_foreground)goto disabled;
 if(!guide72_range(base,0x1000,0)||*(WORD*)(ULONG_PTR)base!=0x5a4d)goto disabled;
 nt=kbm1_u32(base+0x3c);if(nt>0xe00)goto disabled;nt+=base;
 if(kbm1_u32(nt)!=0x4550||*(WORD*)(ULONG_PTR)(nt+4)!=0x14c||kbm1_u32(nt+8)!=0x46a64663UL||
    *(WORD*)(ULONG_PTR)(nt+24)!=0x10b||kbm1_u32(nt+40)!=0x5896eaUL||kbm1_u32(nt+80)!=0x18b8000UL)goto disabled;
 g_kbm1_base=base;
 expected[0]=0xa1;*(DWORD*)(expected+1)=base+0xe77b7c;expected[5]=0x83;expected[6]=0xec;expected[7]=8;
 if(!guide72_signature(base+0x3a9760,(const BYTE*)"\x8b\xc1\x8b\x4c\x24\x04\x8b\x80\x88\x0b\x00\x00",12)||!guide72_signature(base+0x37ebe0,activate_sig,6)||!guide72_signature(base+0x3d8410,tech_sig,11)||
    !guide72_signature(base+0x3c4fb0,radial_sig,6)||!guide72_signature(base+0x37bf20,equip_sig,8)||
    !guide72_signature(base+0x3c5390,expected,8)||
    !guide72_signature(base+0x37e2a0,death_sig,9)||
    !guide72_signature(base+0x3d8700,kbm1_hooks[5].bytes,11)||
    !guide72_signature(base+0x542bc0,kbm1_hooks[6].bytes,6))goto disabled;
 /* KBM25: defaults are compiled in; native Controls owns saved bindings. */
 g_kbm2_ui_global=base+0xe77b7c;g_kbm2_cont=base+0x3c5398;
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)kbm2_mouse_wrap-(base+0x3c5395);
 patch[5]=patch[6]=patch[7]=0x90;
 g_kbm10_radial_cont=base+0x3c4fb6;
 radial[0]=0xe9;*(DWORD*)(radial+1)=(DWORD)(ULONG_PTR)kbm10_radial_wrap-(base+0x3c4fb5);radial[5]=0x90;
 g_kbm11_request_cont=base+0x37bf28;g_kbm11_activate_cont=base+0x37ebe6;
 request[0]=0xe9;*(DWORD*)(request+1)=(DWORD)(ULONG_PTR)kbm11_request_wrap-(base+0x37bf25);
 request[5]=request[6]=request[7]=0x90;
 activate[0]=0xe9;*(DWORD*)(activate+1)=(DWORD)(ULONG_PTR)kbm11_activate_wrap-(base+0x37ebe5);activate[5]=0x90;
 if(!guide72_patch(base+0x3c4fb0,radial,6))goto disabled;
 if(!guide72_patch(base+0x37bf20,request,8))goto undo_radial;
 if(!guide72_patch(base+0x37ebe0,activate,6))goto undo_request;
 if(!guide72_patch(base+0x3c5390,patch,8))goto undo_activate;
 g_kbm2_installed=1;tk_install();
 m109_atomic_line(g_tk_prompt_installed?"TK4 READY input and prompt":"TK4 READY input only; prompt signature mismatch");
 m109_atomic_line("KBM25 INSTALLED native PC setting, native keyboard state, Alt equip; legacy KBM slot activation/assignment blocked; native legacy slot cleanup; controller path unchanged");
 for(i=0;i<13;++i){p=m109_cat(line,i<8?"KBM11 CAST ":"KBM11 SHIFT_EQUIP ");p=m109_cat(p,i<8?kbm2_names[i]:kbm9_equipment_names[i-8]);p=fire1_num(p," vk=",kbm9_hud_key(i));*p=0;m109_atomic_line(line);}
 return;
 undo_activate:guide72_patch(base+0x37ebe0,activate_sig,6);
 undo_request:guide72_patch(base+0x37bf20,equip_sig,8);
 undo_radial:guide72_patch(base+0x3c4fb0,radial_sig,6);
 disabled:m109_atomic_line("KBM9 DISABLED unsupported image/signature/API/invalid or duplicate bindings; no KBM hotkeys");
}
