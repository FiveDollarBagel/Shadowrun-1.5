/* JIP1: read-only final-loading snapshots on the existing render sampler.
 * No timing, frame-rate, socket, route or native state writes. */
static DWORD g_jip1_tick,g_jip1_started,g_jip1_active;
static void cj2_io_snapshot(DWORD *v);
static void jip1_observe(DWORD now){
 DWORD owner=g_fov_base+0x153e520,manager,scene,scenevt,world,local,parent,conduit;
 DWORD v[20],io[16],i,active; char line[850],*p;
 if(g_jip1_started&&(DWORD)(now-g_jip1_tick)<1000)return;
 g_jip1_started=1;g_jip1_tick=now;
 /* Exact getter and owner type used to ground these raw native fields. */
 if(mp1_read(g_fov_base,0x280cd0)!=0x0fb8818dUL ||
    cj1_byte(g_fov_base,0x280cd6)!=0xc3 ||
    mp1_read(owner,0)!=g_fov_base+0xb3b784)return;
 manager=mp1_read(g_fov_base,0xdb63d8);scene=mp1_read(manager,0x68);scenevt=cj1_rva(scene);
 active=scenevt==0xb0d2ec || scenevt==0xb0b85c;
 if(!active&&!g_jip1_active)return;g_jip1_active=active;
 ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231550))();
 v[0]=mp1_read(owner,0x68);v[1]=mp1_read(owner,0x80);
 v[2]=mp1_read(owner,0xfb8);v[3]=mp1_read(owner,0xfbc);
 local=mp1_read(owner,0x1138);v[4]=local;v[5]=mp1_read(local,0xb28);
 v[6]=cj1_byte(local,0x1b0);v[7]=cj1_byte(local,0x1b1);
 parent=mp1_read(owner,0xca8);conduit=mp1_read(parent,0xb04);
 v[8]=mp1_read(conduit,0x170);v[9]=mp1_read(conduit,0x174);
 v[10]=mp1_read(owner,0xf60);v[11]=mp1_read(owner,0xf68);v[12]=mp1_read(owner,0xf6c);v[17]=cj1_byte(owner,0xaf8);
 ((MI_ROSTER_LOCK)(ULONG_PTR)(g_fov_base+0x231560))();
 world=mp1_read(g_fov_base,0xe7905c);v[13]=world;v[14]=cj1_byte(world,0x5a);
 v[15]=mp1_read(world,0xa8);v[16]=cj1_byte(world,0xe0);
 p=m109_cat(line,"JIP1 GATE");cj1_field(&p," tick=",now);cj1_field(&p," scene=",scenevt);
 cj1_field(&p," phase=",v[0]);cj1_field(&p," status=",v[1]);
 cj1_field(&p," owner_fb8=",v[2]);cj1_field(&p," owner_fbc=",v[3]);
 cj1_field(&p," local=",v[4]);cj1_field(&p," flags_b28=",v[5]);
 cj1_field(&p," local_1b0=",v[6]);cj1_field(&p," local_1b1=",v[7]);
 cj1_field(&p," conduit170=",v[8]);cj1_field(&p," conduit174=",v[9]);
 cj1_field(&p," owner_f60=",v[10]);cj1_field(&p," owner_f68=",v[11]);cj1_field(&p," owner_f6c=",v[12]);
 cj1_field(&p," world=",v[13]);cj1_field(&p," world_5a=",v[14]);cj1_field(&p," world_a8=",v[15]);cj1_field(&p," world_e0=",v[16]);
 cj1_field(&p," af8=",v[17]);cj1_field(&p," pawn=",g_kbm2_pawn_handle);*p=0;m109_atomic_line(line);
 cj2_io_snapshot(io);
 p=m109_cat(line,"JIP1 IO_TOTAL");cj1_field(&p," tick=",now);
 for(i=0;i<16;i++){char key[12],num[16];char*q=m109_cat(key," c");u32dec(num,i);q=m109_cat(q,num);q=m109_cat(q,"=");*q=0;cj1_field(&p,key,io[i]);}
 *p=0;m109_atomic_line(line);
}
