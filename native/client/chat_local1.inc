/* CI10: native editor with isolated multiplayer chat transport. UI calls are confined to CD4's render thread.
 * Windows messages enqueue input; native keyboard polling supplies releases.
 * Existing gameplay packet formats and relay service remain unchanged. */
#include "chat_local1_signatures.inc"
typedef int (STDCALL *CL_TRANSLATE)(const void*);
typedef short (STDCALL *CL_KEYSTATE)(int);
typedef struct {DWORD hwnd,message,key,param,time;LONG x,y;} CL_MSG;
typedef struct {DWORD kind,key,mods;} CL_EVENT;
typedef struct {WORD text[161];DWORD team;WORD name[33];DWORD sent,side,self;} CL_LINE;
typedef void* (STDCALL *CL_ALLOC)(void*,DWORD,DWORD,DWORD);
typedef int (STDCALL *CL_FREE)(void*,DWORD,DWORD);
static CL_ALLOC g_cl_alloc;static CL_FREE g_cl_free;
static DWORD local_instance_tag(void);
static CL_TRANSLATE g_cl_translate;
static CL_KEYSTATE g_cl_keystate;
static DWORD g_cl_poll_original,g_cl_edit,g_cl_previous[5],g_cl_open_key,g_cl_channel;
static DWORD g_cl_tick,g_cl_started,g_cl_logs,g_cl_connection,g_cl_count,g_cl_scroll,g_cl_sent_tick;
static DWORD g_cl_surface,g_cl_dirty,g_cl_latch,g_cl_focus_owned;
static volatile DWORD g_cl_filter_tick,g_cl_filter_seen;
static volatile DWORD g_cl_cancel,g_cl_lock;
static DWORD g_cl_qhead,g_cl_qtail;
static CL_EVENT g_cl_queue[64];
static CL_LINE g_cl_initial[32];
static CL_LINE *g_cl_lines=g_cl_initial;
static DWORD g_cl_capacity=32;
static WORD g_cl_last_display[1024];
static DWORD g_cl_pc_attempted;
static DWORD cl_state(void){return __atomic_load_n(&g_cl_state,__ATOMIC_ACQUIRE);}
static void cl_state_set(DWORD n){__atomic_store_n(&g_cl_state,n,__ATOMIC_RELEASE);}
/* CJ1: release is only a fence for the two chat dismissal keys. Waiting for
 * every physical key (including W, Shift or mouse buttons) could indefinitely
 * suppress gameplay after sending. Run from render/message/poll paths so a
 * paused keyboard device cannot strand the global chat state. Focus is always
 * restored by cl_close on the UI thread BEFORE state 3 is published. */
static void cl_release_check(void){
 DWORD expected=3;
 if(cl_state()!=3||pGetAsyncKeyState(0x0d)<0||pGetAsyncKeyState(0x1b)<0)return;
 __atomic_compare_exchange_n(&g_cl_state,&expected,0,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
}
static void cl_lock(void){while(__atomic_exchange_n(&g_cl_lock,1,__ATOMIC_ACQUIRE)){} }
static void cl_unlock(void){__atomic_store_n(&g_cl_lock,0,__ATOMIC_RELEASE);}
static void cl_log(const char *s){if(g_cl_logs++<24)m109_atomic_line(s);}
static DWORD cl_mods(void){
 DWORD m=0;if(g_cl_keystate(0x10)<0)m|=2;if(g_cl_keystate(0x11)<0)m|=4;if(g_cl_keystate(0x12)<0)m|=8;return m;
}
static void cl_enqueue(DWORD kind,DWORD key,DWORD mods){
 DWORD n;cl_lock();n=(g_cl_qhead+1)&63;
 if(n==g_cl_qtail)__atomic_store_n(&g_cl_cancel,1,__ATOMIC_RELEASE);
 else{g_cl_queue[g_cl_qhead].kind=kind;g_cl_queue[g_cl_qhead].key=key;g_cl_queue[g_cl_qhead].mods=mods;g_cl_qhead=n;}
 cl_unlock();
}
static int cl_pop(CL_EVENT *e){int ok=0;cl_lock();if(g_cl_qhead!=g_cl_qtail){*e=g_cl_queue[g_cl_qtail];g_cl_qtail=(g_cl_qtail+1)&63;ok=1;}cl_unlock();return ok;}
static void cl_queue_clear(void){cl_lock();g_cl_qtail=g_cl_qhead;cl_unlock();}
static void cl_request(DWORD key){
 DWORD expected=0;
 if(key!=0x0d||!g_cl_installed||!g_cv_ready||!g_cl_filter_seen||
    (DWORD)(pGetTickCount()-g_cl_filter_tick)>250||
    (DWORD)(pGetTickCount()-g_cl_tick)>250||!cd_should_draw()||!cd_keyboard_scope())return;
 if(pGetAsyncKeyState(0x11)<0||pGetAsyncKeyState(0x12)<0||pGetAsyncKeyState(0x5b)<0||pGetAsyncKeyState(0x5c)<0)return;
 if(!__atomic_compare_exchange_n(&g_cl_state,&expected,4,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return;
 g_cl_mi_owner=0;
 g_cl_open_key=key;g_cl_started=pGetTickCount();g_cl_tick=g_cl_started;
 __atomic_store_n(&g_cl_cancel,0,__ATOMIC_RELEASE);cl_queue_clear();cl_state_set(1);
}
static int cl_mi_request(DWORD owner,DWORD team){(void)owner;(void)team;return 0;}
static void cl_check_open(void){
 DWORD down,edges,now,state;
 if(!g_cl_installed)return;
 down=pGetAsyncKeyState(0x0d)<0?1:0;
 edges=down&~__atomic_exchange_n(&g_cl_latch,down,__ATOMIC_ACQ_REL);state=cl_state();now=pGetTickCount();
 if((state==1||state==2)&&(DWORD)(now-g_cl_tick)>1000)__atomic_store_n(&g_cl_cancel,1,__ATOMIC_RELEASE);
 if(!state&&edges)cl_request(0x0d);
}
static int cl_message(void *p){
 CL_MSG *m=(CL_MSG*)p;DWORD state,mods,input;
 if(!g_cl_installed||!m)return 0;
 input=cd_u32(g_fov_base,0xe79680);
 if(!guide72_range(input,0x54,0)||m->hwnd!=cd_u32(input,0x50))return 0;
 cl_release_check();state=cl_state();
 if(m->message==0x100&&!state&&!(m->param&0x40000000UL)&&m->key==0x0d){
  cl_request(m->key);state=cl_state();if(state)return 1;
 }
 if(!state)return 0;
 if(m->message==0x104||m->message==0x105){__atomic_store_n(&g_cl_cancel,1,__ATOMIC_RELEASE);return 0;}
 if(m->message==0x20a&&state==2){
  int delta=(short)(m->key>>16);if(delta)cl_enqueue(5,delta>0?0x21:0x22,0);return 1;
 }
 if(m->message>=0x200&&m->message<=0x20e)return 1;
 if(m->message<0x100||m->message>0x109)return 0;
 if(state==3||state==4)return 1;
 if(m->key==g_cl_open_key&&(m->message==0x100||m->message==0x101)){
  if(m->message==0x101)g_cl_open_key=0;return 1;
 }
 mods=cl_mods();
 if(m->message==0x100){
  if(m->key==0x1b){cl_enqueue(3,0,0);return 1;}
  if(m->key==0x0d){if(!(m->param&0x40000000UL))cl_enqueue(4,0,0);return 1;}
  /* CHAT1: toggle on the render thread; never deliver Tab to native focus traversal. */
  if(m->key==0x09){if(!(m->param&0x40000000UL))cl_enqueue(7,0,0);return 1;}
  if(m->key==0x21||m->key==0x22){cl_enqueue(5,m->key,0);return 1;}
  cl_enqueue(1,m->key,mods);
  /* PreTranslate returning 1 skips the game's TranslateMessage call. Request
   * normal Windows WM_CHAR generation here exactly once, then consume it. */
  g_cl_translate(m);return 1;
 }
 if(m->message==0x101){if(m->key==0x09)return 1;cl_enqueue(2,m->key,mods);return 1;}
 if(m->message==0x102){if(m->key>=32&&m->key!=127&&m->key<=0xffff)cl_enqueue(6,m->key,mods);return 1;}
 return 1;
}
static int cl_setup_error(const char *stage,int result){
 char line[180],*p=line;
 p=m109_cat(p,"CI8 editor setup failed at ");p=m109_cat(p,stage);
 p=m109_cat(p," result=");p=m109_hex(p,(DWORD)result);*p=0;cl_log(line);return 0;
}
/* Retail builtin registration B7DBxx registers XuiEdit, not the separate PC
 * multiline editor group. B9F884 registers all four companion classes and
 * resolves their IMM32 callbacks. Calling only B9F7CC would leave them null. */
static int cl_pc_ready(void){
 DWORD o;for(o=0x158866c;o<=0x1588678;o+=4)if(!cd_u32(g_fov_base,o))return 0;
 for(o=0x158877c;o<=0x15887a0;o+=4)if(!cd_u32(g_fov_base,o))return 0;
 return 1;
}
static int cl_pc_init(void){
 DWORD o;int result;
 if(cl_pc_ready())return 1;
 if(g_cl_pc_attempted)return 0;
 g_cl_pc_attempted=1;
 /* Never repeat a partly completed group registration or replace a different
  * owner's initialized classes. A partial failure stays disabled this run. */
 for(o=0x158866c;o<=0x1588678;o+=4)if(cd_u32(g_fov_base,o))return cl_setup_error("partial PC editor registration",0x80004005UL);
 result=((int (CDECL*)(void))(ULONG_PTR)(g_fov_base+0x79f884))();
 if(result<0)return cl_setup_error("native PC editor initialization",result);
 if(!cl_pc_ready())return cl_setup_error("PC editor classes/IMM callbacks",0x80004005UL);
 cl_log("CI8 native PC editor group initialized; four classes and IMM callbacks ready");return 1;
}
static int cl_property(DWORD h,const WORD *name,const char *stage,DWORD setter,DWORD number,const WORD *text){
 DWORD id=0,v[4];int result;((CD_VALUE)(ULONG_PTR)(g_fov_base+0x785c4f))(v);
 result=((CD_PROP_ID)(ULONG_PTR)(g_fov_base+0x775693))(h,name,&id);
 if(result>=0){
  if(text)result=((CD_TEXT)(ULONG_PTR)(g_fov_base+0x785da5))((DWORD)(ULONG_PTR)v,text);
  else ((CD_NUMBER)(ULONG_PTR)(g_fov_base+setter))(v,number);
  if(result>=0)result=((CD_PROP)(ULONG_PTR)(g_fov_base+0x777cf1))(h,id,0,v);
 }
 ((CD_VALUE)(ULONG_PTR)(g_fov_base+0x786215))(v);
 return result<0?cl_setup_error(stage,result):1;
}
static DWORD cl_focus(DWORD user){return (DWORD)((CD_ONE)(ULONG_PTR)(g_fov_base+0x7809a0))(user);}
static int cl_set_focus(DWORD h,DWORD user){return ((CD_TWO)(ULONG_PTR)(g_fov_base+0x78275b))(h,user);}
static void cl_restore_focus(void){
 DWORD i,current=cl_focus(255),manager;
 if(g_cl_mi_owner){
  manager=cd_u32(g_fov_base,0xdb63d8);
  if(!guide72_range(manager,0x68,0)||cd_u32(manager,0x64)!=g_cl_mi_owner){
   if(g_cl_focus_owned&&current==g_cl_edit)cl_set_focus(0,255);
   g_cl_focus_owned=0;return;
  }
 }
 if(g_cl_focus_owned&&(current==g_cl_edit||!current)){
  cl_set_focus(0,255);
  if(cd_valid(g_cl_previous[4]))cl_set_focus(g_cl_previous[4],255);
  else for(i=0;i<4;i++)if(cd_valid(g_cl_previous[i]))cl_set_focus(g_cl_previous[i],i);
 }
 g_cl_focus_owned=0;
}
static void cl_close(void){
 DWORD owner=g_cl_mi_owner;
 if(!g_cl_installed)return;
 cl_restore_focus();if(cd_valid(g_cl_edit))host_visible(g_cl_edit,0);
 g_cl_mi_owner=0;
 g_cl_open_key=0;cl_queue_clear();cl_state_set(3);g_kbm2_armed=0;g_cl_dirty=1;
 if(owner==g_mi_owner&&owner){g_mi_chat_page=0;mi_refresh(owner,1);}
}
static void cl_surface_destroy(void){
 if(!g_cl_installed)return;
 if(cl_state()==1||cl_state()==2)cl_close();
 g_cl_edit=0;g_cl_surface=0;g_cl_last_display[0]=0;
}
static int cl_open(void){
 DWORD h=0,i;int result;const char *stage="surface";
 if(!g_cd_root||!cd_valid(g_cd_root))return cl_setup_error(stage,0x80004005UL);
 if(!cl_pc_init())return 0;
 if(g_cl_surface!=g_cd_root){g_cl_edit=0;g_cl_surface=g_cd_root;g_cl_last_display[0]=0;}
 if(!cd_valid(g_cl_edit)){
  stage="XuiMultilineEdit creation";
  result=((CD_CREATE)(ULONG_PTR)(g_fov_base+0x77bcff))(L"XuiMultilineEdit",&h);
  if(result<0||!h){cl_setup_error(stage,result<0?result:(int)0x80004005UL);goto failed;}
  if(!cl_property(h,L"Visual","Visual",0,0,L"Edit_SR_btn_main_small")||
     !cl_property(h,L"TextLimit","TextLimit",0x785d1c,160,0)||
     !cl_property(h,L"Multiline","Multiline",0x785ce4,0,0)||
     !cl_property(h,L"Opacity","Opacity",0x785d38,0,0))goto failed;
  result=((CD_TWO)(ULONG_PTR)(g_fov_base+0x781017))(g_cd_root,h);
  if(result<0){cl_setup_error("canvas attachment",result);goto failed;}
  if(!mi_place(h,cd_should_draw()==2?380:28,cd_should_draw()==2?620:506,cd_should_draw()==2?340:600,30)){
   cl_setup_error("initial layout",0x80004005UL);goto failed;
  }
  /* XuiCreateObject does not initialize an object tree. Retail B8353D
   * initializes the visual/children, then delivers XM_INIT (0x13). The PC
   * editor's B9B2FA handler allocates its selection storage at +A8 there.
   * Without it Ctrl+A reaches B9CB81 with a null selection buffer.
   * Initialize exactly once, before text assignment, focus or key delivery. */
  result=((CD_TWO)(ULONG_PTR)(g_fov_base+0x78353d))(h,0);
  if(result<0){cl_setup_error("native object initialization",result);goto failed;}
  g_cl_edit=h;h=0;
  cl_log("CI8 native editor object initialized; visual and selection storage ready");
 }
 if(!mi_place(g_cl_edit,cd_should_draw()==2?380:28,cd_should_draw()==2?620:506,cd_should_draw()==2?340:600,30)){
  cl_setup_error("layout",0x80004005UL);goto failed;
 }
 result=((CD_TEXT)(ULONG_PTR)(g_fov_base+0x77b80b))(g_cl_edit,L"");
 if(result<0){cl_setup_error("initial text",result);goto failed;}
 for(i=0;i<5;i++)g_cl_previous[i]=cl_focus(i==4?255:i);
 host_visible(g_cl_edit,1);g_cl_focus_owned=1;
 result=cl_set_focus(g_cl_edit,255);
 if(result<0||cl_focus(255)!=g_cl_edit){
  cl_setup_error("focus acquisition",result<0?result:(int)0x80004005UL);cl_restore_focus();host_visible(g_cl_edit,0);goto failed;
 }
 g_cl_scroll=0;g_cl_dirty=1;cl_state_set(2);cl_log("CJ1 native editor opened; keyboard composition in PC/controller mode");return 1;
failed:
 /* Native destruction detaches a partially initialized child as well. It
  * must never be cached and reused after a failed XM_INIT. */
 if(h&&cd_valid(h))((CD_ONE)(ULONG_PTR)(g_fov_base+0x77bd38))(h);
 return 0;
}
static void cl_native_event(const CL_EVENT *e){
 DWORD m[5],p[4]={0,0,0,0};
 m[0]=20;m[2]=0;m[4]=(DWORD)(ULONG_PTR)p;
 if(e->kind==6){m[1]=0x26;m[3]=12;p[0]=e->key;p[1]=e->mods;p[2]=255;}
 else{m[1]=e->kind==1?0x24:0x25;m[3]=16;p[0]=e->key;p[1]=0;p[2]=e->mods;p[3]=255;}
 ((CD_TWO)(ULONG_PTR)(g_fov_base+0x77adf4))(g_cl_edit,(DWORD)(ULONG_PTR)m);
}
/* Each session retains its complete history. Grow before publishing a message;
 * allocation failure leaves the draft open instead of silently discarding it. */
static int cl_reserve(void){
 CL_LINE *p;DWORD capacity,i;
 if(g_cl_count<g_cl_capacity)return 1;
 if(!g_cl_alloc||!g_cl_free||g_cl_capacity>0x7fffffffUL/(2*sizeof(CL_LINE)))return 0;
 capacity=g_cl_capacity*2;p=(CL_LINE*)g_cl_alloc(0,capacity*sizeof(CL_LINE),0x3000,4);if(!p)return 0;
 for(i=0;i<g_cl_count;i++)p[i]=g_cl_lines[i];
 if(g_cl_lines!=g_cl_initial)g_cl_free(g_cl_lines,0,0x8000);
 g_cl_lines=p;g_cl_capacity=capacity;return 1;
}
static void cl_identity(CL_LINE *line){
 static const WORD hex[]=L"0123456789ABCDEF";static MI_ROSTER_SNAPSHOT roster;
 DWORD tag=local_instance_tag(),i;line->name[0]=0;line->side=0xffffffffUL;line->self=1;
 mi_roster_capture(g_fov_base,&roster);
 if(roster.complete)for(i=0;i<roster.count;i++)if(roster.player[i].xuid_lo==tag&&roster.player[i].xuid_hi==0x53485255UL){
  DWORD j;for(j=0;j<32&&roster.player[i].name[j];j++)line->name[j]=roster.player[i].name[j];line->name[j]=0;
  line->side=roster.player[i].team;break;
 }
 if(!line->name[0]){mi_add(line->name,33,L"Shadowrun");for(i=0;i<4;i++)line->name[9+i]=hex[(tag>>(12-i*4))&15];line->name[13]=0;}
}
static int cn_send(const CL_LINE*line);
static void cn_pump(void);
static void cl_send(void){
 DWORD p=(DWORD)((CD_ONE)(ULONG_PTR)(g_fov_base+0x77b7da))(g_cl_edit),i,n=0,start=0;
 CL_LINE line;mem_zero(&line,sizeof(line));
 for(i=0;i<160;i++){
  WORD c;if(!guide72_range(p+2*i,2,0))break;c=*(WORD*)(ULONG_PTR)(p+2*i);if(!c)break;
  if(c>=0xd800&&c<=0xdfff)continue;if(c<32||c==127)c=' ';line.text[n++]=c;
 }
 while(n&&line.text[n-1]==' ')n--;while(start<n&&line.text[start]==' ')start++;
 if(n>start){
  for(i=start;i<n;i++)line.text[i-start]=line.text[i];line.text[n-start]=0;
  cl_identity(&line);line.team=g_cl_channel;line.sent=pGetTickCount();
  cl_lock();if(!cl_reserve()){cl_unlock();cl_log("CI8 history allocation failed; draft retained");return;}
  cl_unlock();if(!cn_send(&line))return;cl_lock();
  g_cl_lines[g_cl_count++]=line;g_cl_scroll=0;g_cl_sent_tick=line.sent;cl_unlock();
  cl_log("CI10 message queued with local echo");
 }
 cl_close();
}
static int cl_history_sync(void){
 DWORD connection=0;int changed;
 ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231550))();
 if(cd_u32(g_fov_base+0x153e520,0x68)==7)connection=cd_u32(g_fov_base+0x153e520,0xe28);
 ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231560))();
 cl_lock();changed=connection!=g_cl_connection;
 if(changed){
  /* Channel follows the same match lifetime as history, including disconnect. */
  g_cl_connection=connection;g_cl_channel=0;g_cl_count=g_cl_scroll=0;g_cl_dirty=1;
  if(g_cl_lines!=g_cl_initial&&g_cl_free)g_cl_free(g_cl_lines,0,0x8000);
  g_cl_lines=g_cl_initial;g_cl_capacity=32;
 }
 cl_unlock();return changed;
}
/* Retired MATCH INFO chat interface; kept only for old probe address numbering. */
static void cl_history_page(WORD *text,DWORD *page,DWORD *pages,DWORD *connection){text[0]=0;*page=0;*pages=1;*connection=g_cl_connection;}
static void cl_display(void){cv_update();}
static void cl_pump(int ready){
 DWORD state,scope,now;CL_EVENT e;
 if(!g_cl_installed)return;cl_release_check();now=pGetTickCount();g_cl_tick=now;state=cl_state();
 scope=g_cl_mi_owner?(g_cl_mi_owner==g_mi_owner&&cd_scope(1)==4?4:0):cd_should_draw();
 if(cl_history_sync()){
  if(state==1||state==2){cl_close();state=3;}
 }
 rules_poll();score_pump();rules_refresh_models();cn_pump();
 if((!scope||!cd_keyboard_scope()||__atomic_exchange_n(&g_cl_cancel,0,__ATOMIC_ACQ_REL))&&(state==1||state==2)){cl_close();state=3;}
 if(!ready||!scope)return;
 if(state==1){if(!cl_open())cl_close();state=cl_state();}
 if(state==2&&cl_focus(255)!=g_cl_edit){cl_close();state=3;}
 if(state==2){
  while(cl_pop(&e)){
   if(e.kind==3){cl_close();break;}
   if(e.kind==4){cl_send();break;}
   if(e.kind==5){
    if(g_cl_mi_owner){
     mi_refresh(g_cl_mi_owner,1);
     if(e.key==0x21){if(g_mi_chat_page+1<g_mi_chat_pages)g_mi_chat_page++;}else if(g_mi_chat_page)g_mi_chat_page--;
     mi_refresh(g_cl_mi_owner,1);
    }else{DWORD max;cl_lock();max=g_cl_count;if(e.key==0x21){if(g_cl_scroll+1<max)g_cl_scroll++;}else if(g_cl_scroll)g_cl_scroll--;cl_unlock();}
    g_cl_dirty=1;
   }
   else if(e.kind==7){g_cl_channel^=1;g_cl_dirty=1;}
   else cl_native_event(&e);
  }
 }
 cl_display();
}
static void CDECL cl_filter(DWORD device){
 DWORD axes,i,state;
 if(!g_cl_installed)return;
 if(!guide72_range(device,0x14,0)||cd_u32(device,0)!=g_fov_base+0xb3a02c||cd_u32(device,0x10)!=186)goto invalid;
 axes=cd_u32(device,0xc);if(!guide72_range(axes,0x2e8,1))goto invalid;
 g_cl_filter_tick=pGetTickCount();g_cl_filter_seen=1;
 cl_release_check();cl_check_open();state=cl_state();if(!state)return;
 /* Native 676E10 writes 170 keyboard channels, 6 relative mouse channels,
  * 8 buttons, then 2 absolute pointer coordinates. Keep pointer coordinates. */
 for(i=0;i<184;i++){
  *(DWORD*)(ULONG_PTR)(axes+i*4)=0;
 }
 /* Release checks deliberately ignore unrelated physical keys. The caller
  * already sampled the native device; the next poll resumes ordinary input. */
 return;
invalid:
 g_cl_filter_seen=0;__atomic_store_n(&g_cl_cancel,1,__ATOMIC_RELEASE);
}
__declspec(naked) static void cl_poll_wrap(void){__asm{
 push ecx
 call dword ptr [g_cl_poll_original]
 pushfd
 pushad
 mov ebx,esp
 sub esp,528
 and esp,-16
 fxsave [esp]
 fninit
 cld
 push dword ptr [ebx+36]
 call cl_filter
 add esp,4
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 lea esp,[esp+4]
 ret
}}
static void cl_install(void){
 DWORD base=g_fov_base,i,j,expected,target;HMODULE user;BYTE bytes[32];
 if(g_cl_installed||!g_cd_installed)return;
 for(i=0;i<sizeof(cl_signatures)/sizeof(cl_signatures[0]);i++){
  for(j=0;j<cl_signatures[i].size;j++)bytes[j]=cl_signatures[i].bytes[j];
  for(j=0;j+4<=cl_signatures[i].size;j++)if(cl_signatures[i].relocations&(1UL<<j))*(DWORD*)(bytes+j)+=base-0x400000UL;
  if(!guide72_signature(base+cl_signatures[i].rva,bytes,cl_signatures[i].size))goto failed;
 }
 user=find_module("user32.dll");if(!user)goto failed;
 g_cl_translate=(CL_TRANSLATE)pe_getproc(user,"TranslateMessage");g_cl_keystate=(CL_KEYSTATE)pe_getproc(user,"GetKeyState");
 if(!g_cl_translate||!g_cl_keystate)goto failed;
 {
  HMODULE kernel=find_module("kernel32.dll");
  g_cl_alloc=kernel?(CL_ALLOC)pe_getproc(kernel,"VirtualAlloc"):0;
  g_cl_free=kernel?(CL_FREE)pe_getproc(kernel,"VirtualFree"):0;
  if(!g_cl_alloc||!g_cl_free)goto failed;
 }
 expected=base+0x276e10;if(!guide72_signature(base+0xb3a034,(BYTE*)&expected,4))goto failed;
 g_cl_poll_original=expected;target=(DWORD)(ULONG_PTR)cl_poll_wrap;
 if(!guide72_patch(base+0xb3a034,(BYTE*)&target,4))goto failed;
 g_cl_installed=1;cl_log("CI10 INSTALLED: shared native font; acknowledged match/team chat");return;
failed:m109_atomic_line("CI8 installation failed; interactive chat disabled; CD4 display retained");
}
