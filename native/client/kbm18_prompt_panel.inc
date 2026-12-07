/* KBM18: exact HUDBinding::DrawHelp call sites, not a screen rectangle.
 * 910d22 draws the help panel sprite vector; 910de9 draws the obsolete
 * assignment instruction. KBM20 also covers the two magic help-text paths.
 * The panel may contain baked key art: record its original commands before
 * suppressing them. Do not claim individual key artwork has been recovered.
 */
static DWORD g_kbm18_installed,g_kbm18_attempted,g_kbm18_capture;
static DWORD g_kbm18_resource,g_kbm18_view,g_kbm18_panel_calls,g_kbm18_hint_calls;
static DWORD g_kbm20_text_calls[3];
static DWORD g_kbm18_count,g_kbm18_flushed,g_kbm18_log_tick;
#define KBM18_MAX 16
typedef struct {DWORD resource,view,type,texture,asset[20],command[40];} KBM18_PANEL;
static KBM18_PANEL g_kbm18_panels[KBM18_MAX];
static int kbm18_matches(DWORD view){
 DWORD now,manager,human;
 if(!g_kbm18_installed||!g_kbm5_installed||g_kbm5_capture||
    !view||view!=g_kbm5_hide_view||!pGetTickCount||!pGetCurrentThreadId||
    pGetCurrentThreadId()!=g_kbm5_thread)return 0;
 now=pGetTickCount();manager=kbm1_u32(g_kbm1_base+0xe79680);
 if(now-g_kbm5_hide_tick>=250||!g_kbm4_device_valid||
    manager!=g_kbm4_device_manager||
    (g_kbm5_gate!=0&&g_kbm5_gate!=7&&g_kbm5_gate!=21))return 0;
 /* KBM19: DrawHelp can run before the next bar render refreshes this cache.
  * Cache expiry is a request to recheck devices, not a native-HUD decision.
  * Rejecting expiry here made the old panel reappear at every 250ms boundary.
  * Use the same query and lifetime as the bar, retaining controller fallback. */
 if(now-g_kbm4_device_tick>=250){
  if(!guide72_range(manager,0x94,0)||kbm1_u32(manager)!=g_kbm1_base+0xb39fc4)return 0;
  g_kbm4_device_result=kbm2_device_gate(manager);g_kbm4_device_tick=now;
 }
 if(g_kbm4_device_result)return 0;
 if(!guide72_range(view,0x48c,0)||!*(BYTE*)KBM5_PTR(view+0x14)||!*(BYTE*)KBM5_PTR(view+0x50))return 0;
 /* The guided lesson wheel uses its original highlighted-item help, including
  * the numbered slot instructions. Let the title draw its panel and text. */
 human=kbm1_resolve(kbm1_u32(view+0x460),0x694);
 if(human&&*(BYTE*)KBM5_PTR(human+0x67c)){
  if(tk_training_mode()==TK_LESSON)return 0;
 }
 return 1;
}
static void kbm18_panel_command(DWORD cmd){
 DWORD i,type;
 if(!g_kbm18_capture||!pGetCurrentThreadId||pGetCurrentThreadId()!=g_kbm5_thread||
    !guide72_range(cmd,0xa0,1))return;
 type=kbm1_u32(cmd+0x8c);
 if(type!=1&&type!=3)return;
 if(kbm1_try_lock()){
  for(i=0;i<g_kbm18_count;++i)
   if(g_kbm18_panels[i].resource==g_kbm18_resource&&g_kbm18_panels[i].type==type)break;
  if(i==g_kbm18_count&&i<KBM18_MAX){
   KBM18_PANEL *r=&g_kbm18_panels[i];
   mem_zero(r,sizeof(*r));r->resource=g_kbm18_resource;r->view=g_kbm18_view;r->type=type;
   r->texture=kbm1_u32(cmd+(type==1?0x80:0x84));
   if(guide72_range(g_kbm18_resource,sizeof(r->asset),0))kbm5_copy(r->asset,KBM5_PTR(g_kbm18_resource),sizeof(r->asset));
   kbm5_copy(r->command,KBM5_PTR(cmd),sizeof(r->command));++g_kbm18_count;
  }
  g_kbm1_lock=0;
 }
 /* Keep native construction, texture ownership and queue cleanup. */
 kbm5_hide_command(cmd);
}
static void __attribute__((thiscall)) kbm18_panel(void *self,float *pos,float *scale,void *view,DWORD x,DWORD y,float sat){
 DWORD enabled=kbm18_matches((DWORD)(ULONG_PTR)view);
 if(enabled){++g_kbm18_panel_calls;g_kbm18_resource=(DWORD)(ULONG_PTR)self;g_kbm18_view=(DWORD)(ULONG_PTR)view;g_kbm18_capture=1;}
 ((KBM5_SPRITE)(ULONG_PTR)(g_kbm1_base+0x38ad20))(self,pos,scale,view,x,y,sat);
 if(enabled)g_kbm18_capture=0;
}
static void kbm20_text(void *view,DWORD font,float *pos,const WORD **text,float *color,DWORD align,float scale,DWORD kind){
 if(kbm18_matches((DWORD)(ULONG_PTR)view)){++g_kbm18_hint_calls;++g_kbm20_text_calls[kind];return;}
 ((KBM4_TEXT)(ULONG_PTR)(g_kbm1_base+0x38d000))(view,font,pos,text,color,align,scale);
}
static void __attribute__((thiscall)) kbm18_assignment(void *view,DWORD font,float *pos,const WORD **text,float *color,DWORD align,float scale){
 kbm20_text(view,font,pos,text,color,align,scale,0);
}
static void __attribute__((thiscall)) kbm20_magic_ready(void *view,DWORD font,float *pos,const WORD **text,float *color,DWORD align,float scale){
 kbm20_text(view,font,pos,text,color,align,scale,1);
}
static void __attribute__((thiscall)) kbm20_magic_other(void *view,DWORD font,float *pos,const WORD **text,float *color,DWORD align,float scale){
 kbm20_text(view,font,pos,text,color,align,scale,2);
}
static void kbm18_flush(void){
 DWORD i,now;KBM18_PANEL r;char line[1400],*p;
 if(!g_kbm18_installed||!pGetTickCount)return;
 now=pGetTickCount();if(now-g_kbm18_log_tick<3000)return;g_kbm18_log_tick=now;
 if(!kbm1_try_lock())return;
 p=m109_cat(line,"KBM20 PROMPT_PANEL");p=fire1_num(p," panel_calls=",g_kbm18_panel_calls);
 p=fire1_num(p," help_hidden=",g_kbm18_hint_calls);
 p=fire1_num(p," assignment=",g_kbm20_text_calls[0]);p=fire1_num(p," magic_ready=",g_kbm20_text_calls[1]);p=fire1_num(p," magic_other=",g_kbm20_text_calls[2]);p=fire1_num(p," unique=",g_kbm18_count);
 *p=0;g_kbm1_lock=0;m109_atomic_line(line);
 while(1){
  if(!kbm1_try_lock())return;
  if(g_kbm18_flushed==g_kbm18_count){g_kbm1_lock=0;return;}
  r=g_kbm18_panels[g_kbm18_flushed++];g_kbm1_lock=0;
  p=m109_cat(line,"KBM20 PANEL_ART caller_rva=00510D27");p=jump1_hexfield(p," resource=",r.resource);
  p=jump1_hexfield(p," view=",r.view);p=fire1_num(p," type=",r.type);p=jump1_hexfield(p," texture=",r.texture);
  p=m109_cat(p," asset=");for(i=0;i<20;++i){if(i)p=m109_cat(p,",");p=m109_hex(p,r.asset[i]);}
  p=m109_cat(p," command=");for(i=0;i<40;++i){if(i)p=m109_cat(p,",");p=m109_hex(p,r.command[i]);}
  *p=0;m109_atomic_line(line);
 }
}
static void kbm18_install(void){
 static const DWORD sites[4]={0x510d22,0x510de9,0x510f30,0x510fa5};
 static const BYTE sigs[4][5]={{0xe8,0xf9,0x9f,0xe7,0xff},{0xe8,0x12,0xc2,0xe7,0xff},
  {0xe8,0xcb,0xc0,0xe7,0xff},{0xe8,0x56,0xc0,0xe7,0xff}};
 const void *targets[4]={kbm18_panel,kbm18_assignment,kbm20_magic_ready,kbm20_magic_other};
 BYTE patch[5];DWORD i,a;
 if(g_kbm18_attempted||!g_kbm5_installed)return;g_kbm18_attempted=1;
 for(i=0;i<4;++i)if(!guide72_signature(g_kbm1_base+sites[i],sigs[i],5))goto fail;
 for(i=0;i<4;++i){
  a=g_kbm1_base+sites[i];patch[0]=0xe8;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)targets[i]-(a+5);
  if(!guide72_patch(a,patch,5)){
   while(i){--i;guide72_patch(g_kbm1_base+sites[i],sigs[i],5);}goto fail;
  }
 }
 g_kbm18_installed=1;m109_atomic_line("KBM20 INSTALLED all three F-help text branches and native panel; KBM19 flicker fix retained; KBM11 input unchanged");return;
fail:
 m109_atomic_line("KBM20 DISABLED prompt signatures/patch unavailable; original prompts retained");
}
