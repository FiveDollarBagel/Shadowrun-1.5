/* MP1: focused client test. No packet formats, route decisions, server tick
 * rate, FPS limit, money, weapon creation or native inventory order changed.
 *
 * Crash 05BD4: 325DA0 overwrites the already resolved purchase slot with
 * pawn+835 (kInvalidWeapon=7). 325DB8 returns NULL for slots >=4, and
 * 325DBF dereferences it. Keep the original resolved slot when +835 is invalid.
 * Valid saved slots retain byte-for-byte retail behavior. Do not globally
 * change GUID lookup, skip exception handlers, or swallow access violations.
 */
static DWORD mp1_read(DWORD p,DWORD offset){
 return p&&p<=0xffffffffUL-offset-4&&guide72_range(p+offset,4,0)?*(DWORD*)(ULONG_PTR)(p+offset):0;
}
static DWORD g_mp1_attempted,g_mp1_guard,g_mp1_cont;
/* MP1a: 03298 confirms the earlier resolved slot can itself be 7. The
 * native full-inventory selector falls back to active slots 834/833, both
 * of which can be invalid in smoke. At the COMMON purchase lookup, choose
 * primary slot 0 only for kInvalidWeapon (7). This is an explicit fallback
 * replacement policy: native drop and pickup messages still handle the item.
 * Do not globally alter slot selection or GUID lookup. */
static DWORD g_mp1a_cont;
static volatile DWORD g_mp1a_fallbacks;
__declspec(naked) static void mp1a_slot_wrap(void){__asm{
 pushfd
 cmp byte ptr [esp+0x18],7
 jne slot_ready
 mov byte ptr [esp+0x18],0
 lock inc dword ptr [g_mp1a_fallbacks]
 slot_ready:
 popfd
 mov ecx,dword ptr [esp+0x14]
 push ecx
 mov ecx,esi
 jmp dword ptr [g_mp1a_cont]
}}
static volatile DWORD g_mp1_prevented,g_mp1_last_slot,g_mp1_last_saved;
__declspec(naked) static void mp1_purchase_wrap(void){__asm{
 pushfd
 mov al,byte ptr [esi+0x835]
 cmp al,4
 jb valid_saved
 lock inc dword ptr [g_mp1_prevented]
 mov byte ptr [g_mp1_last_saved],al
 push eax
 mov eax,dword ptr [esp+0x1c]
 mov dword ptr [g_mp1_last_slot],eax
 pop eax
 jmp preserve_slot
 valid_saved:
 mov byte ptr [esp+0x18],al
 preserve_slot:
 popfd
 mov ecx,esi
 jmp dword ptr [g_mp1_cont]
}}
static void mp1_install(void){
 static const BYTE sig[]={0x8a,0x86,0x35,0x08,0,0,0x8b,0xce,0x88,0x44,0x24,0x14};
 static const BYTE next[]={0xe8,0x0f,0xcc,0x21,0,0x8b,0x4c,0x24,0x14,0x51,0x8b,0xce,0xe8,0xe3,0x92,0x21,0};
 BYTE patch[12],fallback[7];DWORD i,base=g_fov_base;
 if(g_mp1_attempted||!base)return;g_mp1_attempted=1;
 if(!guide72_signature(base+0x325da0,sig,sizeof(sig))||
    !guide72_signature(base+0x325dac,next,sizeof(next)))goto disabled;
 for(i=0;i<12;i++)patch[i]=0x90;
 patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)mp1_purchase_wrap-(base+0x325da5);
 g_mp1_cont=base+0x325dac;
 for(i=0;i<7;i++)fallback[i]=0x90;
 fallback[0]=0xe9;*(DWORD*)(fallback+1)=(DWORD)(ULONG_PTR)mp1a_slot_wrap-(base+0x325db6);
 g_mp1a_cont=base+0x325db8;
 if(!guide72_patch(base+0x325da0,patch,12))goto disabled;
 if(!guide72_patch(base+0x325db1,fallback,7)){
  if(!guide72_patch(base+0x325da0,sig,sizeof(sig)))m109_atomic_line("MP1a ERROR: partial purchase patch; close the game");
  goto disabled;
 }
 g_mp1_guard=1;m109_atomic_line("MP1a purchase guards installed; invalid common slot uses primary slot 0; frame cap unchanged");return;
 disabled:m109_atomic_line("MP1a purchase guards DISABLED: signature/protection mismatch; do not run crash reproduction");
}
/* MP1b: native lobby animation owns navigation. The guest keyframes in
 * host_asset_1 now point Team.Down to Ready; host keyframes keep Host Options.
 * A one-time property setter was overwritten by the animation after init.
 * Keep only role-dependent visibility here. Never change focus, synthesize
 * input, re-enable the button every frame, or override countdown navigation. */
static DWORD g_mp1_lobby_root,g_mp1_lobby_owner,g_mp1_lobby_role=2;
static void mp1_lobby(DWORD o,int force){
 DWORD root=mp1_read(o,4),role=host_is_owner()?1:0;
 if(!root)return;
 if(force)g_mp1_lobby_root=0;
 if(g_mp1_lobby_owner==o&&g_mp1_lobby_root==root&&g_mp1_lobby_role==role)return;
 host_visible(g_host_lobby_button,role);
 g_mp1_lobby_owner=o;g_mp1_lobby_root=root;g_mp1_lobby_role=role;
 m109_atomic_line(role?"MP1c lobby host navigation uses native timeline":"MP1c lobby guest navigation uses native timeline");
}
/* Observational render-thread diagnostics. Focus is sampled once per rendered
 * frame; no controller poll or synthetic key is added. Rates use wall-clock
 * milliseconds and frame deltas, not a render-frame timeout. Bounded logs
 * contain no chat contents, authentication data, or packet payloads.
 */
static DWORD g_mp1_frames,g_mp1_tick,g_mp1_sample,g_mp1_last_frame,g_mp1_last_frames;
static DWORD g_mp1_last_state=0xffffffffUL,g_mp1_last_conn,g_mp1_last_af8;
static DWORD g_mp1_scene,g_mp1_modal,g_mp1_focus,g_mp1_focus_rows,g_mp1_state_rows,g_mp1_pause_rows,g_mp1_reported;
static DWORD g_mp1a_reported;
static void mp1_line(const char *tag,DWORD a,DWORD b,DWORD c,DWORD d){
 host21_lobby_log(tag,a,b,c,d);
}
#include "chat_join1.inc"
#include "join_progress1.inc"
static void jip3r_applied(const DWORD *r);
#include "join_progress2.inc"
#include "join_progress3.inc"
#include "join_progress3_readiness.inc"
#include "network_pacing4.inc"
#include "private_bandwidth1.inc"
#include "private_bandwidth2.inc"
#include "host_capacity1.inc"
#include "lobby_join1.inc"
static void mp1_frame(void){
 DWORD now,mgr,scene,modal,owner,focus,state=0,connection=0,rep=0,dt;
 if(!g_mp1_attempted||!pGetTickCount)return;
 now=pGetTickCount();++g_mp1_frames;wd1_sample(now);tol2_flush(now);jip4_observe(now);pbw1_observe(now);hc1_observe(now);lj1_observe(now);
 if(g_mp1a_reported!=g_mp1a_fallbacks){g_mp1a_reported=g_mp1a_fallbacks;
  mp1_line("MP1a PURCHASE_FALLBACK tick/count/invalid_slot/replacement_slot",now,g_mp1a_reported,7,0);
 }
 if(g_mp1_last_frame&&(DWORD)(now-g_mp1_last_frame)>250&&g_mp1_pause_rows<64){
  ++g_mp1_pause_rows;mp1_line("MP1 FRAME_GAP tick/ms/frame/guard",now,now-g_mp1_last_frame,g_mp1_frames,g_mp1_guard);
 }
 g_mp1_last_frame=now;
 if(g_mp1_reported!=g_mp1_prevented){g_mp1_reported=g_mp1_prevented;
  mp1_line("MP1 PURCHASE_RETAIN tick/count/invalid_saved/resolved_slot",now,g_mp1_reported,g_mp1_last_saved,g_mp1_last_slot&255);
 }
 if(SR_COMPACT_TRACE)return;
 mgr=mp1_read(g_fov_base,0xdb63d8);scene=mp1_read(mgr,0x68);modal=mp1_read(mgr,0x64);owner=modal?modal:scene;focus=mp1_read(owner,0x48);
 if((scene!=g_mp1_scene||modal!=g_mp1_modal||focus!=g_mp1_focus)&&g_mp1_focus_rows<768){
  ++g_mp1_focus_rows;g_mp1_scene=scene;g_mp1_modal=modal;g_mp1_focus=focus;
  mp1_line("MP1 UI_FOCUS tick/scene_vt_rva/modal_vt_rva/focus",now,scene?mp1_read(scene,0)-g_fov_base:0,modal?mp1_read(modal,0)-g_fov_base:0,focus);
  mp1_line("MP1 UI_FRAME tick/frame/control_mode/owner",now,g_mp1_frames,k25_mode(),owner);
 }
 /* Native roster lock matches the existing chat/Match Info snapshots. */
 if((DWORD)(now-g_mp1_sample)<100)return;
 g_mp1_sample=now;
 ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231550))();
 state=mp1_read(g_fov_base+0x153e520,0x68);
 connection=mp1_read(g_fov_base+0x153e520,0xe28);
 rep=mp1_read(g_fov_base+0x153e520,0xaf8);
 ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231560))();
 dt=now-g_mp1_tick;
 if((state!=g_mp1_last_state||connection!=g_mp1_last_conn||rep!=g_mp1_last_af8||dt>=5000)&&g_mp1_state_rows<1024){
  ++g_mp1_state_rows;g_mp1_last_state=state;g_mp1_last_conn=connection;g_mp1_last_af8=rep;
  mp1_line("MP1 JOIN_STATE tick/state68/replication_af8/connection",now,state,rep,connection);
  mp1_line("MP1 FRAME_RATE tick/elapsed_ms/rendered_frames/control_mode",now,dt,g_mp1_frames-g_mp1_last_frames,k25_mode());
  g_mp1_tick=now;g_mp1_last_frames=g_mp1_frames;
 }
}
