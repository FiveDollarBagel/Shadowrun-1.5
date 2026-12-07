/* JIP3 readiness: separate changed-APPLY retention and bounded per-key
 * serialization summaries. Native image SHA256 c03c4e4e5b04ed972b013b5a124c8e37b339b5c58a1ae82ff1f2c0df95e6d567.
 * No native state, queue, timing, packet or FPS modifications.
 * SEND stages are before serialization / after fragmentation, NOT delivery.
 * Native message/frame addresses are reusable correlation hints, not unique IDs.
 * All native reads occur while native call owns these objects. Reporter reads
 * copied scalars only. APPLY and SEND use independent locks/storage/drop counts.
 */
#define JIP3R_APPLY_CAP 64
#define JIP3R_APPLY_FIELDS 21
#define JIP3R_FLOW_CAP 32
#define JIP3R_FLOW_FIELDS 33
#define JIP3R_LIST_CAP 128
static DWORD g_jip3r_attempted,g_jip3r_installed,g_jip3r_error,g_jip3r_cont[2];
static volatile DWORD g_jip3r_apply_lock,g_jip3r_flow_lock,g_jip3r_report_lock;
static volatile DWORD g_jip3r_apply_count,g_jip3r_apply_drop,g_jip3r_flow_count,g_jip3r_flow_drop,g_jip3r_flow_evict,g_jip3r_bad_list,g_jip3r_short_list;
static DWORD g_jip3r_apply_used,g_jip3r_started,g_jip3r_tick;
static DWORD g_jip3r_apply[JIP3R_APPLY_CAP][JIP3R_APPLY_FIELDS],g_jip3r_apply_drain[JIP3R_APPLY_CAP][JIP3R_APPLY_FIELDS];
static DWORD g_jip3r_flow[JIP3R_FLOW_CAP][JIP3R_FLOW_FIELDS],g_jip3r_flow_drain[JIP3R_FLOW_CAP][JIP3R_FLOW_FIELDS];
static BYTE g_jip3r_flow_valid[JIP3R_FLOW_CAP],g_jip3r_flow_dirty[JIP3R_FLOW_CAP];
static DWORD jip3r_rva(DWORD a){return a>=g_fov_base?a-g_fov_base:a;}
static void jip3r_zero(DWORD *v,DWORD n){DWORD i;for(i=0;i<n;i++)v[i]=0;}
static int jip3r_message(DWORD p){return jip2_span(p,0x124)&&jip2_word(p,0)==g_fov_base+0xb3a838&&jip2_word(p,0xd0)==0&&(jip2_word(p,0x120)&0x1e);}
/* Called from existing JIP2 changed-write hook before its flood-prone ring.
 * At native29E63D: EDI=resolved target, ECX=mask, ESI=value,
 * EAX=after, EBX=changed. NativeESP=r+9. Original transaction is +24h;
 * +28h is message virtual-dispatch return. Normal history dispatcher246030
 * contributes return +50h; local owner24B460 then contributes return +70h.
 */
static void jip3r_applied(const DWORD *r){
 DWORD row[JIP3R_APPLY_FIELDS],i,msg,dispatch,upstream=0,origin=0,origin_caller=0,batch=0,pipe=0,owner;
 if(g_jip3r_installed!=3||!g_fov_base)return;
 if(!jip2_span((DWORD)(ULONG_PTR)r,38*4))return;
 if(!(r[4]&r[6]&0x1e))return;
 msg=r[18];if(!jip3r_message(msg))return;
 dispatch=r[19];
 if(dispatch==g_fov_base+0x246160){
  upstream=r[29];
  if(upstream==g_fov_base+0x24b4b7){origin=1;origin_caller=r[37];}
  else if(upstream==g_fov_base+0x25c4fe){
   origin=2;batch=r[37];
   if(jip2_span(batch,0x3c)&&jip2_word(batch,0)==g_fov_base+0xb359ac){
    pipe=jip2_word(batch,8); /* provenance only; no dereference here */
   }
  }
 }else if(dispatch==g_fov_base+0x25a4b3)origin=3;
 jip3r_zero(row,JIP3R_APPLY_FIELDS);owner=g_fov_base+0x153e520;
 row[0]=pGetTickCount?pGetTickCount():0;row[1]=origin;row[2]=jip3r_rva(dispatch);
 row[3]=jip3r_rva(upstream);row[4]=jip3r_rva(origin_caller);row[5]=msg;
 row[6]=jip2_word(msg,0x10);row[7]=jip2_word(msg,0x14);row[8]=jip2_word(msg,0x118);
 row[9]=r[0];row[10]=r[6];row[11]=r[1];row[12]=r[7]^r[4];row[13]=r[7];row[14]=r[4];
 row[15]=jip2_word(owner,0x1138);row[16]=jip2_word(owner,0x68);row[17]=*(BYTE*)(ULONG_PTR)(owner+0xaf8);
 row[18]=batch;row[19]=pipe;row[20]=jip2_word(msg,0x120);
 __atomic_fetch_add(&g_jip3r_apply_count,1,__ATOMIC_RELAXED);
 if(__atomic_exchange_n(&g_jip3r_apply_lock,1,__ATOMIC_ACQUIRE)){__atomic_fetch_add(&g_jip3r_apply_drop,1,__ATOMIC_RELAXED);return;}
 if(g_jip3r_apply_used<JIP3R_APPLY_CAP){for(i=0;i<JIP3R_APPLY_FIELDS;i++)g_jip3r_apply[g_jip3r_apply_used][i]=row[i];++g_jip3r_apply_used;}
 else __atomic_fetch_add(&g_jip3r_apply_drop,1,__ATOMIC_RELAXED);
 __atomic_store_n(&g_jip3r_apply_lock,0,__ATOMIC_RELEASE);
}
/* FLOW row: first,last,count,stage,pipe,conduit,peer_id,target,mask,value,
 * wrapper_rva,delta,declared_count,first_seq_lo/hi,last_seq_lo/hi,
 * first_head/tail,last_head/tail,used,stopped,owner_phase/host,
 * wrapper_addr,transaction_addr,native_frame,valid,first_frame,last_msg_d0,
 * list_index,first_value. Keys intentionally aggregate repeated requests.
 */
static void jip3r_flow_record(DWORD stage,DWORD pipe,DWORD wrapper,DWORD frame,DWORD msg,DWORD index){
 DWORD v[JIP3R_FLOW_FIELDS],now,owner,peer=0,conduit=0,slot=JIP3R_FLOW_CAP,i,j,oldest=0,age=0,vt;
 if(!jip3r_message(msg))return;
 now=pGetTickCount?pGetTickCount():0;owner=g_fov_base+0x153e520;vt=jip2_word(wrapper,0);
 jip3r_zero(v,JIP3R_FLOW_FIELDS);
 v[0]=v[1]=now;v[2]=1;v[3]=stage;v[4]=pipe;v[7]=jip2_word(msg,0x118);
 v[8]=jip2_word(msg,0x120);v[9]=jip2_word(msg,0x11c);v[10]=vt-g_fov_base;
 if(vt==g_fov_base+0xb359ac){v[11]=*(BYTE*)(ULONG_PTR)(wrapper+0x10);v[12]=jip2_word(wrapper,0x38);}
 v[13]=v[15]=jip2_word(msg,0x10);v[14]=v[16]=jip2_word(msg,0x14);
 if(pipe<=0xffffffffUL-0x8084&&jip2_span(pipe+0x48,12)&&jip2_span(pipe+0x8078,12)){
  v[28]|=1;v[17]=v[19]=jip2_word(pipe,0x4c);v[18]=v[20]=jip2_word(pipe,0x50);v[21]=(v[19]-v[20])&0xfff;
  conduit=jip2_word(pipe,0x8078);peer=jip2_word(pipe,0x8080);v[5]=conduit;
  if(jip2_span(conduit,0x178)){v[22]=jip2_word(conduit,0x174);v[28]|=2;}
  if(jip2_span(peer,0xe0)){v[6]=jip2_word(peer,0xdc);v[28]|=4;}
 }
 v[23]=jip2_word(owner,0x68);v[24]=*(BYTE*)(ULONG_PTR)(owner+0xaf8);
 v[25]=wrapper;v[26]=msg;v[27]=frame;v[29]=frame;v[30]=jip2_word(msg,0xd0);v[31]=index;v[32]=v[9];
 __atomic_fetch_add(&g_jip3r_flow_count,1,__ATOMIC_RELAXED);
 if(__atomic_exchange_n(&g_jip3r_flow_lock,1,__ATOMIC_ACQUIRE)){__atomic_fetch_add(&g_jip3r_flow_drop,1,__ATOMIC_RELAXED);return;}
 for(i=0;i<JIP3R_FLOW_CAP;i++){
  if(!g_jip3r_flow_valid[i]){if(slot==JIP3R_FLOW_CAP)slot=i;continue;}
  if((DWORD)(now-g_jip3r_flow[i][1])>=age){age=now-g_jip3r_flow[i][1];oldest=i;}
  if(g_jip3r_flow[i][3]==stage&&g_jip3r_flow[i][4]==pipe&&g_jip3r_flow[i][5]==v[5]&&g_jip3r_flow[i][6]==v[6]&&g_jip3r_flow[i][7]==v[7]&&g_jip3r_flow[i][8]==v[8]&&g_jip3r_flow[i][9]==v[9]&&g_jip3r_flow[i][10]==v[10]&&g_jip3r_flow[i][24]==v[24]){
   v[0]=g_jip3r_flow[i][0];v[2]=g_jip3r_flow[i][2]+1;
   v[13]=g_jip3r_flow[i][13];v[14]=g_jip3r_flow[i][14];v[17]=g_jip3r_flow[i][17];v[18]=g_jip3r_flow[i][18];v[29]=g_jip3r_flow[i][29];v[32]=g_jip3r_flow[i][32];slot=i;break;
  }
 }
 if(slot==JIP3R_FLOW_CAP){slot=oldest;__atomic_fetch_add(&g_jip3r_flow_evict,1,__ATOMIC_RELAXED);}
 for(j=0;j<JIP3R_FLOW_FIELDS;j++)g_jip3r_flow[slot][j]=v[j];
 g_jip3r_flow_valid[slot]=g_jip3r_flow_dirty[slot]=1;
 __atomic_store_n(&g_jip3r_flow_lock,0,__ATOMIC_RELEASE);
}
/* Both native hooks have the same native ESP: pipe EDI, input wrapper+74h.
 * Stage1 before wrapper serialization; stage2 after the fragment loop.
 * History wrapper B359AC stores linked nodes: +24 first, +2c sentinel,
 * +38 declared count; each node [transaction,next,prev]. Bound every walk.
 */
static void CDECL jip3r_capture(DWORD stage,const DWORD *r){
 DWORD pipe,wrapper,vt,node,end,next,msg,frame,i,declared;
 if(g_jip3r_installed!=3||!g_fov_base||stage<1||stage>2)return;
 pipe=r[0];frame=(DWORD)(ULONG_PTR)(r+9);wrapper=r[38];
 /* A pipe passed by the actual native serializer is alive at both hooks. */
 jip3_note_pipe(pipe);
 if(!jip2_span(wrapper,0x14))return;vt=jip2_word(wrapper,0);
 if(vt==g_fov_base+0xb33c28){msg=jip2_word(wrapper,0x10);jip3r_flow_record(stage,pipe,wrapper,frame,msg,0);return;}
 if(vt!=g_fov_base+0xb359ac)return;
 if(!jip2_span(wrapper,0x3c)){__atomic_fetch_add(&g_jip3r_bad_list,1,__ATOMIC_RELAXED);return;}
 node=jip2_word(wrapper,0x24);end=wrapper+0x2c;declared=jip2_word(wrapper,0x38);
 for(i=0;node!=end&&i<JIP3R_LIST_CAP;i++){
  if(i>=declared||!jip2_span(node,12)){__atomic_fetch_add(&g_jip3r_bad_list,1,__ATOMIC_RELAXED);return;}
  msg=jip2_word(node,0);next=jip2_word(node,4);
  jip3r_flow_record(stage,pipe,wrapper,frame,msg,i);
  if(next==node){__atomic_fetch_add(&g_jip3r_bad_list,1,__ATOMIC_RELAXED);return;}node=next;
 }
 if(node!=end)__atomic_fetch_add(&g_jip3r_short_list,1,__ATOMIC_RELAXED);
 else if(i!=declared)__atomic_fetch_add(&g_jip3r_bad_list,1,__ATOMIC_RELAXED);
}

__declspec(naked) static void jip3r_pre_wrap(void){__asm{
 _emit 0x0f
 _emit 0x1f
 _emit 0x40
 _emit 0x29
 pushfd
 pushad
 mov ebx,esp
 sub esp,220h
 and esp,0fffffff0h
 fxsave [esp]
 mov eax,fs:[34h]
 mov [esp+200h],eax
 mov dword ptr [esp+204h],1f80h
 ldmxcsr [esp+204h]
 fninit
 cld
 push ebx
 push 1
 call jip3r_capture
 add esp,8
 mov eax,[esp+200h]
 mov fs:[34h],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 mov ecx,[esp+74h]
 mov eax,[ecx]
 jmp dword ptr [g_jip3r_cont+0]
}}

__declspec(naked) static void jip3r_post_wrap(void){__asm{
 _emit 0x0f
 _emit 0x1f
 _emit 0x40
 _emit 0x2a
 pushfd
 pushad
 mov ebx,esp
 sub esp,220h
 and esp,0fffffff0h
 fxsave [esp]
 mov eax,fs:[34h]
 mov [esp+200h],eax
 mov dword ptr [esp+204h],1f80h
 ldmxcsr [esp+204h]
 fninit
 cld
 push ebx
 push 2
 call jip3r_capture
 add esp,8
 mov eax,[esp+200h]
 mov fs:[34h],eax
 fxrstor [esp]
 mov esp,ebx
 popad
 popfd
 mov eax,[edi+8078h]
 jmp dword ptr [g_jip3r_cont+4]
}}

static const DWORD g_jip3r_sites[2]={0x26a855,0x26ab1e};
static int jip3r_signatures(void){
 static const BYTE frame[]={0x50,0x83,0xec,0x50,0x53,0x55,0x56,0x57};
 static const BYTE before[]={0x8b,0xf9,0x89,0x7c,0x24,0x18};
 static const BYTE pre[]={0x8b,0x4c,0x24,0x74,0x8b,0x01,0x8b,0x40,0x04,0x8d,0x54,0x24,0x2c,0x52,0xff,0xd0,0x8d,0x4c,0x24,0x2c,0xe8,0xd2,0x28,0xff,0xff,0x8b,0x74,0x24,0x44,0x8b,0x87,0x78,0x80,0,0};
 static const BYTE post[]={0x8b,0x87,0x78,0x80,0,0,0x83,0xb8,0x74,1,0,0,0};
 static const BYTE fragment[]={0x8b,0x38,0x8b,0x4c,0x24,0x20,0x8d,0x04,0xfd,0,0,0,0,0x50,0x51,0x8b,0xcd,0xe8,0,0xf2,0xff,0xff,0x8b,0xf0,0x85,0xf6};
 static const BYTE append[]={0x56,0x8b,0xcd,0xe8,0x77,0xf3,0xff,0xff,0x8b,0x54,0x24,0x18};
 static const BYTE apply_stack[]={0x8b,0xf9,0x8b,0x74,0x24,0x24};
 static const BYTE dispatch[]={0x8b,0x4e,8,0x8b,7,0x8b,0x50,8,0x51,0x8b,0xcf,0xff,0xd2};
 static const BYTE receive[]={0x8b,6,0x50,0x8b,0xcf,0xe8,0x32,0x9b,0xfe,0xff,0x8b,0x76,4};
 if(!g_fov_base||!guide72_signature(g_fov_base+0x26a80d,frame,sizeof(frame))||
    !guide72_signature(g_fov_base+0x26a827,before,sizeof(before))||
    !guide72_signature(g_fov_base+0x26a855,pre,sizeof(pre))||
    !guide72_signature(g_fov_base+0x26ab1e,post,sizeof(post))||
    !guide72_signature(g_fov_base+0x26a96a,fragment,sizeof(fragment))||
    !guide72_signature(g_fov_base+0x26aa51,append,sizeof(append))||
    !guide72_signature(g_fov_base+0x29e5c4,apply_stack,sizeof(apply_stack))||
    !guide72_signature(g_fov_base+0x246153,dispatch,sizeof(dispatch))||
    !guide72_signature(g_fov_base+0x25c4f4,receive,sizeof(receive))||
    mp1_read(g_fov_base+0xb359ac,4)!=g_fov_base+0x258f00||
    mp1_read(g_fov_base+0xb33c28,4)!=g_fov_base+0x240aa0)return 0;
 return 1;
}
static int jip3r_install_hooks(void){
 DWORD i,j,addr,old,tmp,mask=0,prot[2];BYTE saved[2][6],patch[6];int ok;const void *wrap[2];
 if(g_jip3r_attempted)return g_jip3r_installed==3&&!g_jip3r_error;
 g_jip3r_attempted=1;
 if(!pVirtualProtect||!g_guide72_flush||!jip3r_signatures()){g_jip3r_error=1;return 0;}
 wrap[0]=jip3r_pre_wrap;wrap[1]=jip3r_post_wrap;
 for(i=0;i<2;i++){addr=g_fov_base+g_jip3r_sites[i];g_jip3r_cont[i]=addr+6;for(j=0;j<6;j++)saved[i][j]=((BYTE*)(ULONG_PTR)addr)[j];}
 for(i=0;i<2;i++){
  addr=g_fov_base+g_jip3r_sites[i];patch[0]=0xe9;*(DWORD*)(patch+1)=(DWORD)(ULONG_PTR)wrap[i]-(addr+5);patch[5]=0x90;
  if(!pVirtualProtect((void*)(ULONG_PTR)addr,6,0x40,&old)){g_jip3r_error=2;break;}prot[i]=old;
  for(j=0;j<6;j++)((BYTE*)(ULONG_PTR)addr)[j]=patch[j];mask|=1UL<<i;
  ok=g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffff,(void*)(ULONG_PTR)addr,6);
  if(!pVirtualProtect((void*)(ULONG_PTR)addr,6,old,&tmp))ok=0;
  if(!ok){g_jip3r_error=3;break;}
 }
 if(mask!=3||g_jip3r_error)for(i=0;i<2;i++)if(mask&(1UL<<i)){
  addr=g_fov_base+g_jip3r_sites[i];
  if(!pVirtualProtect((void*)(ULONG_PTR)addr,6,0x40,&old)){g_jip3r_error=4;continue;}
  for(j=0;j<6;j++)((BYTE*)(ULONG_PTR)addr)[j]=saved[i][j];
  ok=g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffff,(void*)(ULONG_PTR)addr,6);
  if(!pVirtualProtect((void*)(ULONG_PTR)addr,6,prot[i],&tmp))ok=0;
  if(ok)mask&=~(1UL<<i);else g_jip3r_error=4;
 }
 g_jip3r_installed=mask;return mask==3&&!g_jip3r_error;
}
static void jip3r_install(void){char line[180],*p;int ok=jip3r_install_hooks();p=m109_cat(line,ok?"JIP3 READY_EVENTS":"JIP3 R_INSTALL_FAILED");cj1_field(&p," hooks=",g_jip3r_installed);cj1_field(&p," error=",g_jip3r_error);*p=0;m109_atomic_line(line);}
static void jip3r_observe(DWORD now){
 static const char *an[JIP3R_APPLY_FIELDS]={" tick="," origin="," dispatch_rva="," upstream_rva="," local_caller_rva="," msg="," transaction_lo="," transaction_hi="," target_id="," target="," mask="," value="," before="," after="," changed="," local="," phase="," host="," batch="," batch_context="," msg_mask="};
 static const char *fn[JIP3R_FLOW_FIELDS]={" first_tick="," last_tick="," count="," stage="," pipe="," conduit="," peer_id="," target_id="," mask="," value="," wrapper_rva="," delta="," declared="," first_transaction_lo="," first_transaction_hi="," last_transaction_lo="," last_transaction_hi="," first_head="," first_tail="," last_head="," last_tail="," used="," stopped="," phase="," host="," wrapper="," msg="," frame="," valid="," first_frame="," subtype="," list_index="," first_value="};
 DWORD i,j,n=0,nf=0;char line[1500],*p;
 if(!g_jip3r_attempted||__atomic_exchange_n(&g_jip3r_report_lock,1,__ATOMIC_ACQUIRE))return;
 if(g_jip3r_started&&(DWORD)(now-g_jip3r_tick)<1000){__atomic_store_n(&g_jip3r_report_lock,0,__ATOMIC_RELEASE);return;}
 g_jip3r_started=1;g_jip3r_tick=now;
 if(!__atomic_exchange_n(&g_jip3r_apply_lock,1,__ATOMIC_ACQUIRE)){
  n=g_jip3r_apply_used;for(i=0;i<n;i++)for(j=0;j<JIP3R_APPLY_FIELDS;j++)g_jip3r_apply_drain[i][j]=g_jip3r_apply[i][j];g_jip3r_apply_used=0;
  __atomic_store_n(&g_jip3r_apply_lock,0,__ATOMIC_RELEASE);
 }
 if(!__atomic_exchange_n(&g_jip3r_flow_lock,1,__ATOMIC_ACQUIRE)){
  for(i=0;i<JIP3R_FLOW_CAP;i++)if(g_jip3r_flow_valid[i]&&g_jip3r_flow_dirty[i]){for(j=0;j<JIP3R_FLOW_FIELDS;j++)g_jip3r_flow_drain[nf][j]=g_jip3r_flow[i][j];++nf;g_jip3r_flow_dirty[i]=0;}
  __atomic_store_n(&g_jip3r_flow_lock,0,__ATOMIC_RELEASE);
 }
 for(i=0;i<n;i++){p=m109_cat(line,"JIP3 APPLY");for(j=0;j<JIP3R_APPLY_FIELDS;j++)cj1_field(&p,an[j],g_jip3r_apply_drain[i][j]);*p=0;m109_atomic_line(line);}
 for(i=0;i<nf;i++){p=m109_cat(line,"JIP3 SEND");for(j=0;j<JIP3R_FLOW_FIELDS;j++)cj1_field(&p,fn[j],g_jip3r_flow_drain[i][j]);*p=0;m109_atomic_line(line);}
 p=m109_cat(line,"JIP3 R_TOTAL");cj1_field(&p," tick=",now);cj1_field(&p," hooks=",g_jip3r_installed);
 cj1_field(&p," apply=",__atomic_load_n(&g_jip3r_apply_count,__ATOMIC_RELAXED));cj1_field(&p," apply_dropped=",__atomic_load_n(&g_jip3r_apply_drop,__ATOMIC_RELAXED));
 cj1_field(&p," flow=",__atomic_load_n(&g_jip3r_flow_count,__ATOMIC_RELAXED));cj1_field(&p," flow_dropped=",__atomic_load_n(&g_jip3r_flow_drop,__ATOMIC_RELAXED));cj1_field(&p," flow_evicted=",__atomic_load_n(&g_jip3r_flow_evict,__ATOMIC_RELAXED));
 cj1_field(&p," invalid_list=",__atomic_load_n(&g_jip3r_bad_list,__ATOMIC_RELAXED));cj1_field(&p," bounded_list=",__atomic_load_n(&g_jip3r_short_list,__ATOMIC_RELAXED));*p=0;m109_atomic_line(line);
 __atomic_store_n(&g_jip3r_report_lock,0,__ATOMIC_RELEASE);
}
/* Test-build export calls this accessor; shipping linker discards it. */
static DWORD jip3r_probe_address(DWORD id){switch(id){
 case 0:return (DWORD)(ULONG_PTR)jip3r_capture;case 1:return (DWORD)(ULONG_PTR)jip3r_applied;
 case 2:return (DWORD)(ULONG_PTR)jip3r_install_hooks;case 3:return (DWORD)(ULONG_PTR)jip3r_observe;
 case 4:return (DWORD)(ULONG_PTR)g_jip3r_cont;case 5:return (DWORD)(ULONG_PTR)&g_jip3r_installed;
 case 6:return (DWORD)(ULONG_PTR)&g_jip3r_error;case 7:return (DWORD)(ULONG_PTR)&g_jip3r_attempted;
 case 8:return (DWORD)(ULONG_PTR)g_jip3r_apply;case 9:return (DWORD)(ULONG_PTR)&g_jip3r_apply_used;
 case 10:return (DWORD)(ULONG_PTR)&g_jip3r_apply_count;case 11:return (DWORD)(ULONG_PTR)&g_jip3r_apply_drop;
 case 12:return (DWORD)(ULONG_PTR)&g_jip3r_apply_lock;case 13:return (DWORD)(ULONG_PTR)g_jip3r_flow;
 case 14:return (DWORD)(ULONG_PTR)g_jip3r_flow_valid;case 15:return (DWORD)(ULONG_PTR)&g_jip3r_flow_count;
 case 16:return (DWORD)(ULONG_PTR)&g_jip3r_flow_drop;case 17:return (DWORD)(ULONG_PTR)&g_jip3r_flow_evict;
 case 18:return (DWORD)(ULONG_PTR)&g_jip3r_flow_lock;case 19:return (DWORD)(ULONG_PTR)&g_jip3r_bad_list;
 case 20:return (DWORD)(ULONG_PTR)&g_jip3r_short_list;case 21:return (DWORD)(ULONG_PTR)jip3r_signatures;
 default:return 0;}}
