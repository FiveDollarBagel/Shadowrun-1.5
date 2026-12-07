/* CJ1: rate-limited READ-ONLY join/chat observations, no new native hooks.
 * Raw field names are intentional: connected state 7 is not proof of spawn.
 * Render-thread sampler; network pointers read under the existing roster lock.
 * Logs contain no chat text, account tokens, names or packet payloads.
 */
static DWORD g_cj1_sample,g_cj1_report,g_cj1_frames,g_cj1_started;
static DWORD g_cj1_previous[16],g_cj1_chat=0xffffffffUL;
static DWORD g_cj1_state_since;
static DWORD cj1_byte(DWORD p,DWORD offset){
 return p&&p<=0xffffffffUL-offset-1&&guide72_range(p+offset,1,0)?*(BYTE*)(ULONG_PTR)(p+offset):0xffffffffUL;
}
static DWORD cj1_rva(DWORD object){DWORD vt=mp1_read(object,0);return vt>=g_fov_base?vt-g_fov_base:0;}
static void cj1_field(char **p,const char *name,DWORD n){char h[16];*p=m109_cat(*p,name);u32hex(h,n);*p=m109_cat(*p,h);}
static void cj1_observe(DWORD now,DWORD frames){
 DWORD v[16],i,changed=0,network=g_fov_base+0x153e520,manager,scene,session,input,parent,conduit;
 char line[768],*p;
 if(g_cj1_started&&(DWORD)(now-g_cj1_sample)<250)return;
 g_cj1_sample=now;
 if(!g_cj1_started){g_cj1_started=1;g_cj1_report=now;g_cj1_frames=frames;changed=1;}
 ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231550))();
 v[0]=mp1_read(network,0x68);v[1]=mp1_read(network,0x80);
 v[2]=cj1_byte(network,0xaf8);v[3]=cj1_byte(network,0xe04);
 v[4]=mp1_read(network,0xe28);
 parent=mp1_read(network,0xca8);conduit=mp1_read(parent,0xb04);
 v[5]=parent;v[6]=conduit;v[7]=mp1_read(conduit,0x170);v[8]=mp1_read(conduit,0x174);
 ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231560))();
 manager=mp1_read(g_fov_base,0xdb63d8);scene=mp1_read(manager,0x68);
 session=mp1_read(g_fov_base,0xe79fd8);input=mp1_read(g_fov_base,0xe79680);
 v[9]=cj1_rva(scene);v[10]=cj1_rva(mp1_read(manager,0x64));
 v[11]=cj1_byte(session,0x278);v[12]=cj1_byte(scene,0x24);
 v[13]=mp1_read(g_fov_base,0xe7905c);v[14]=cj1_byte(mp1_read(g_fov_base,0xe77b7c),0x650);
 v[15]=g_kbm2_pawn_handle;
 for(i=0;i<16;i++)if(v[i]!=g_cj1_previous[i])changed=1;
 if(changed&&(v[0]!=g_cj1_previous[0]||v[4]!=g_cj1_previous[4]||!g_cj1_state_since))g_cj1_state_since=now;
 if(g_cj1_chat!=cl_state()){
  g_cj1_chat=cl_state();p=line;p=m109_cat(p,"CJ1 CHAT");
  cj1_field(&p," tick=",now);cj1_field(&p," state=",g_cj1_chat);
  cj1_field(&p," native_focus=",g_cl_installed?cl_focus(255):0);
  cj1_field(&p," editor=",g_cl_edit);cj1_field(&p," focus_owned=",g_cl_focus_owned);
  cj1_field(&p," keyboard_poll_age_ms=",g_cl_filter_seen?now-g_cl_filter_tick:0xffffffffUL);
  cj1_field(&p," foreground=",g_kbm2_foreground&&(DWORD)(ULONG_PTR)g_kbm2_foreground()==mp1_read(input,0x50));
  *p=0;m109_atomic_line(line);
 }
 if(!changed&&(DWORD)(now-g_cj1_report)<5000)return;
 p=line;p=m109_cat(p,"CJ1 JOIN");cj1_field(&p," tick=",now);cj1_field(&p," elapsed_ms=",now-g_cj1_report);
 cj1_field(&p," render_frames=",frames-g_cj1_frames);
 cj1_field(&p," state_age_ms=",now-g_cj1_state_since);
 cj1_field(&p," state68=",v[0]);cj1_field(&p," status80=",v[1]);cj1_field(&p," af8=",v[2]);cj1_field(&p," e04=",v[3]);
 cj1_field(&p," connection=",v[4]);cj1_field(&p," parent_ca8=",v[5]);cj1_field(&p," conduit_b04=",v[6]);
 cj1_field(&p," conduit170=",v[7]);cj1_field(&p," conduit174=",v[8]);
 cj1_field(&p," scene_rva=",v[9]);cj1_field(&p," modal_rva=",v[10]);
 cj1_field(&p," session278=",v[11]);cj1_field(&p," scene24=",v[12]);cj1_field(&p," world=",v[13]);
 cj1_field(&p," ui650=",v[14]);cj1_field(&p," cached_pawn=",v[15]);*p=0;m109_atomic_line(line);
 for(i=0;i<16;i++)g_cj1_previous[i]=v[i];g_cj1_report=now;g_cj1_frames=frames;
}
