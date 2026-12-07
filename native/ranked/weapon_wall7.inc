/* WD16: preserve WD15 successful placement order and all clearance checks.
 * Check slow/vertical throws; after the WD15 search fails, add contact-point
 * inward and higher fallbacks. Native throw remains if all checks fail.
 */
static int wd7_finite(float f){union{float f;DWORD u;}v;v.f=f;return (v.u&0x7f800000UL)!=0x7f800000UL;}
static float wd7_float(DWORD u){union{float f;DWORD u;}v;v.u=u;return v.f;}
static DWORD wd7_bits(float f){union{float f;DWORD u;}v;v.f=f;return v.u;}
static float wd7_sqrt(float x){float y;__asm{fld x
 fsqrt
 fstp y
}return y;}
typedef struct {
 DWORD vt;float early;DWORD pad[2];
 DWORD ignore_a,ignore_b,total,kept,invalid;
 DWORD hits[16][12];
 DWORD pawn_skipped,weapon_skipped;
} WD7_COLLECTOR;
/* CdPoint contains point+normal (8 floats) and two transient CdBody pointers.
 * Follow bounded parent links exactly as native A6DA40; retain root IDs only.
 * Invalid/overflow evidence makes the correction fail open, never "clear". */
static DWORD wd7_root(DWORD body){DWORD i,next;
 for(i=0;i<32;i++){
  if(!guide72_range(body,16,0))return 0;
  next=kbm1_u32(body+12);if(!next)return body;if(next==body)return 0;body=next;
 }return 0;
}
static void CDECL wd7_contact(WD7_COLLECTOR *c,DWORD cp){DWORD a,b,j,*out;
 ++c->total;
 if(!guide72_range(cp,40,0)){c->invalid=1;return;}
 a=wd7_root(kbm1_u32(cp+32));b=wd7_root(kbm1_u32(cp+36));
 if(!a||!b){c->invalid=1;return;}
 if(b==c->ignore_a){++c->pawn_skipped;return;}
 if(b==c->ignore_b){++c->weapon_skipped;return;}
 if(c->kept>=16){c->invalid=1;return;}
 out=c->hits[c->kept++];
 for(j=0;j<8;j++)out[j]=kbm1_u32(cp+j*4);
 out[8]=a;out[9]=kbm1_u32(kbm1_u32(cp+32)+4);
 out[10]=b;out[11]=kbm1_u32(kbm1_u32(cp+36)+4);
}
__declspec(naked) static void wd7_contact_wrap(void){__asm{
 mov eax,[esp+4]
 push eax
 push ecx
 call wd7_contact
 add esp,8
 ret 4
}}
/* Stack collector is not owned by Havok; no native destructor is called. */
__declspec(naked) static void wd7_collector_delete(void){__asm{mov eax,ecx
 ret 4
}}
static const void *g_wd7_vt[]={wd7_collector_delete,wd7_contact_wrap};
static void wd7_collector(WD7_COLLECTOR *c,DWORD pawn,DWORD weapon){
 mem_zero(c,sizeof(*c));c->vt=(DWORD)(ULONG_PTR)g_wd7_vt;c->early=3.40282e38f;
 c->ignore_a=pawn;c->ignore_b=weapon;
}
typedef void (__thiscall *WD7_CAST)(void*,void*,void*,void*,void*);
static void wd7_cast(DWORD world,DWORD *collidable,float *transform,const float *end,
 WD7_COLLECTOR *sweep,WD7_COLLECTOR *overlap){
 __declspec(align(16)) float input[8];DWORD i;
 for(i=0;i<8;i++)input[i]=0;
 for(i=0;i<3;i++)input[i]=end[i];input[3]=1;
 input[4]=1.1920928955078125e-7f;input[5]=.02f;
 collidable[2]=(DWORD)(ULONG_PTR)transform;
 ((WD7_CAST)(ULONG_PTR)(g_kbm1_base+0x6a6200))((void*)(ULONG_PTR)world,collidable,input,sweep,overlap);
}
static int wd7_wall(WD7_COLLECTOR *c,float dx,float dz,int initial,DWORD *hit){
 DWORD i,j;float n[3],d,len,along;
 if(c->invalid)return -1;
 for(i=0;i<c->kept;i++){
  for(j=0;j<8;j++)if(!wd7_finite(wd7_float(c->hits[i][j])))return -1;
  for(j=0;j<3;j++)n[j]=wd7_float(c->hits[i][4+j]);
  d=wd7_float(c->hits[i][7]);len=n[0]*n[0]+n[1]*n[1]+n[2]*n[2];
  if(len<.9f||len>1.1f)return -1;
  /* A negative start-contact distance is an existing intersection, not
   * a future wall approach. Edge normals may be tangent to the throw.
   * Ignore direction/vertical filters only for penetration beyond .025;
   * proposed placements still require the unchanged full-shape clearance. */
  if(initial&&d<-.025f){
   for(j=0;j<12;j++)hit[j]=c->hits[i][j];return 1;
  }
  /* WD8 trace #5: a penetrating wall edge returned |Ny|=.663;
   * .65 rejected it. Accept oblique sides up to .75 while still rejecting
   * floor/ceiling normals and retaining the into-surface direction test. */
  if(n[1]<-.75f||n[1]>.75f)continue;
  along=dx*n[0]+dz*n[2];
  if(along>=-.15f)continue;
  if(initial?(d>.025f):(d<0||d>1))continue;
  for(j=0;j<12;j++)hit[j]=c->hits[i][j];return 1;
 }return 0;
}
static int wd7_clear(WD7_COLLECTOR *sweep,WD7_COLLECTOR *overlap){DWORD i,j;
 if(sweep->invalid||overlap->invalid||sweep->kept)return 0;
 for(i=0;i<overlap->kept;i++){
  for(j=0;j<8;j++)if(!wd7_finite(wd7_float(overlap->hits[i][j])))return 0;
  if(wd7_float(overlap->hits[i][7])<=.025f)return 0;
 }return 1;
}
/* Diagnostic only. Snapshot before query scratch dies; no pointers are later
 * dereferenced by the logger. At most three retained contacts per collector,
 * with total/kept/captured counts so truncation is explicit. */
static void wd8_contacts(WD8_CONTACTS *d,WD7_COLLECTOR *c){
 DWORD i,j,root,shape;d->total=c->total;d->kept=c->kept;d->invalid=c->invalid;
 d->pawn_skipped=c->pawn_skipped;d->weapon_skipped=c->weapon_skipped;
 d->captured=c->kept<3?c->kept:3;
 for(i=0;i<d->captured;i++){
  for(j=0;j<12;j++)d->words[i][j]=c->hits[i][j];
  for(j=12;j<16;j++)d->words[i][j]=0xffffffffUL;
  root=c->hits[i][10];
  if(!guide72_range(root,0x20,0))continue;
  d->words[i][12]=kbm1_u32(root+0x1c);shape=kbm1_u32(root);
  if(!guide72_range(shape,16,0))continue;
  d->words[i][13]=kbm1_u32(shape);d->words[i][14]=kbm1_u32(shape+12);
  d->words[i][15]=shape;
 }
}
static void wd8_cast_log(WD1_DROP *r,DWORD i,float *tr,const float *end,
 WD7_COLLECTOR *sweep,WD7_COLLECTOR *overlap){DWORD j;WD8_CAST_LOG *d;
 if(i>=5)i=4;d=&r->wd8_casts[i];
 for(j=0;j<3;j++){d->start[j]=wd7_bits(tr[12+j]);d->end[j]=wd7_bits(end[j]);}
 wd8_contacts(&d->sweep,sweep);wd8_contacts(&d->overlap,overlap);
}
/* WD15 path probe: a stack-owned retail hkSphereShape (type 3, radius .08).
 * Constructor layout verified at retail A51DB0; it is never registered,
 * referenced, released or destroyed. The clone retains the weapon filter.
 * This checks transit of the release origin; the separate full-weapon cast
 * checks its final volume. Neither check alone establishes safe placement. */
static int wd15_contacts_valid(WD7_COLLECTOR *c,int initial){DWORD i,j;float n,d;
 if(c->invalid)return 0;
 for(i=0;i<c->kept;i++){
  for(j=0;j<8;j++)if(!wd7_finite(wd7_float(c->hits[i][j])))return 0;
  n=0;for(j=4;j<7;j++)n+=wd7_float(c->hits[i][j])*wd7_float(c->hits[i][j]);
  if(n<.9f||n>1.1f)return 0;
  d=wd7_float(c->hits[i][7]);if(initial?(d<=.025f):(d<0||d>1))return 0;
 }return 1;
}
static void wd15_inward(WD7_COLLECTOR *c,const float *p,float *nx,float *nz,float *score,int initial){
 DWORD i;float x,z,h,side,d,rank;
 if(c->invalid)return;
 for(i=0;i<c->kept;i++){
  x=wd7_float(c->hits[i][4]);z=wd7_float(c->hits[i][6]);
  h=x*x+z*z;d=wd7_float(c->hits[i][7]);
  if(!wd7_finite(h)||!wd7_finite(d)||h<.4375f||h>1.1f)continue;
  side=(p[0]-wd7_float(c->hits[i][0]))*x+(p[2]-wd7_float(c->hits[i][2]))*z;
  if(!wd7_finite(side)|| (side>-.025f&&side<.025f))continue;
  rank=initial?1.f-d:1.f-d*.01f;
  if(rank<=*score)continue;
  h=wd7_sqrt(h);if(side<0)h=-h;
  *nx=x/h;*nz=z/h;*score=rank;
 }
}
/* Edge triangles can return almost vertical normals or a normal whose
 * horizontal projection points along/outside the wall. The contact-to-pawn
 * vector is an independent fallback direction, NOT proof of clearance.
 * Select the closest usable horizontal contact; transit/support/full-shape
 * checks remain mandatory. This direction is used only after WD15 fails. */
static void wd16_contact_direction(WD7_COLLECTOR *c,const float *p,float *x,float *z,float *best,int initial){
 DWORD i,j;float dx,dz,h,n,d;int valid;
 if(c->invalid)return;
 for(i=0;i<c->kept;i++){
  valid=1;for(j=0;j<8;j++)if(!wd7_finite(wd7_float(c->hits[i][j])))valid=0;
  if(!valid)continue;
  n=0;for(j=4;j<7;j++)n+=wd7_float(c->hits[i][j])*wd7_float(c->hits[i][j]);
  d=wd7_float(c->hits[i][7]);
  if(n<.9f||n>1.1f||(initial?(d>.025f):(d<0||d>1)))continue;
  dx=p[0]-wd7_float(c->hits[i][0]);dz=p[2]-wd7_float(c->hits[i][2]);h=dx*dx+dz*dz;
  if(!wd7_finite(h)||h<.01f||h>9.f||h>=*best)continue;
  *best=h;h=wd7_sqrt(h);*x=dx/h;*z=dz/h;
 }
}
/* With no useful horizontal heading, a nearby side contact still matters.
 * Do not reinterpret a floor/ceiling alone as a wall. Deep intersections
 * retain WD15's existing handling. Validate the complete bounded collector. */
static int wd16_vertical_wall(WD7_COLLECTOR *c,DWORD *hit){
 DWORD i,j,index=16;float n,d,ny;
 if(c->invalid)return -1;
 for(i=0;i<c->kept;i++){
  for(j=0;j<8;j++)if(!wd7_finite(wd7_float(c->hits[i][j])))return -1;
  n=0;for(j=4;j<7;j++)n+=wd7_float(c->hits[i][j])*wd7_float(c->hits[i][j]);
  if(n<.9f||n>1.1f)return -1;
  d=wd7_float(c->hits[i][7]);ny=wd7_float(c->hits[i][5]);
  if(d<=.025f&&ny>=-.75f&&ny<=.75f&&index==16)index=i;
 }
 if(index==16)return 0;
 for(j=0;j<12;j++)hit[j]=c->hits[index][j];return 1;
}
#include "weapon_path17.inc"
#include "weapon_wall18.inc"
#include "weapon_wall20.inc"
__declspec(noinline) static int wd15_path(WD1_DROP *r,DWORD world,DWORD *col,float *tr,const float *p,
 DWORD pawn,DWORD weapon,WD7_COLLECTOR *sweep,WD7_COLLECTOR *overlap){
 __declspec(align(16)) DWORD sphere[8];
 __declspec(align(16)) float path[16];
 float end[3];DWORD i,shape=col[0];int clear;
 mem_zero(sphere,sizeof(sphere));sphere[0]=g_kbm1_base+0xbcb12c;
 sphere[1]=0x00010000UL;sphere[3]=3;sphere[4]=wd7_bits(.08f);
 for(i=0;i<16;i++)path[i]=0;path[0]=path[5]=path[10]=path[15]=1;
 path[12]=p[0];path[13]=p[1]+1.f;path[14]=p[2];
 for(i=0;i<3;i++)end[i]=tr[12+i];
 col[0]=(DWORD)(ULONG_PTR)sphere;
 wd7_collector(sweep,pawn,weapon);wd7_collector(overlap,pawn,weapon);
 wd7_cast(world,col,path,end,sweep,overlap);
 col[0]=shape;col[2]=(DWORD)(ULONG_PTR)tr;
 wd8_cast_log(r,r->wd7_sweeps,path,end,sweep,overlap);++r->wd7_sweeps;
 ++r->wd15_paths;
 clear=!sweep->kept&&wd15_contacts_valid(sweep,0)&&wd15_contacts_valid(overlap,1);
 if(!clear)clear=wd20_start_item(r,world,path,sweep,overlap);
 if(!clear){++r->wd15_path_rejects;wd17_record(r,path,end,sweep,overlap);wd18_direction(r,path,end,sweep,overlap);}
 return clear;
}
__declspec(noinline) static int wd15_support(WD1_DROP *r,DWORD world,DWORD *col,float *tr,
 DWORD pawn,DWORD weapon,WD7_COLLECTOR *sweep,WD7_COLLECTOR *overlap){
 float end[3],nearest=2.f,d;DWORD i,hit=0;int supported,extended=0;
 end[0]=tr[12];end[1]=tr[13]-3.f;end[2]=tr[14];
 wd7_collector(sweep,pawn,weapon);wd7_collector(overlap,pawn,weapon);
 wd7_cast(world,col,tr,end,sweep,overlap);
 wd8_cast_log(r,r->wd7_sweeps,tr,end,sweep,overlap);++r->wd7_sweeps;
 ++r->wd15_supports;
 /* WD19: retry once from the SAME origin to six units only when both
  * short-query collectors are empty and valid. Never look through an
  * observed obstacle, invalid query or initial overlap to find a floor. */
 if(!sweep->kept&&!overlap->kept&&!sweep->invalid&&!overlap->invalid){
  end[1]=tr[13]-6.f;extended=1;++r->wd19_extended;
  wd7_collector(sweep,pawn,weapon);wd7_collector(overlap,pawn,weapon);
  wd7_cast(world,col,tr,end,sweep,overlap);
  wd8_cast_log(r,r->wd7_sweeps,tr,end,sweep,overlap);++r->wd7_sweeps;
 }
 supported=wd15_contacts_valid(sweep,0)&&wd15_contacts_valid(overlap,1)&&sweep->kept;
 if(supported){
  for(i=0;i<sweep->kept;i++){d=wd7_float(sweep->hits[i][7]);if(d<nearest){nearest=d;hit=i;}}
  /* A wall on the way down is not proof of a floor. */
  supported=wd7_float(sweep->hits[hit][5])>=.5f;
 }
 if(extended){if(supported)++r->wd19_accepted;else ++r->wd19_rejected;}
 if(!supported)++r->wd15_support_rejects;
 return supported;
}
/* Fixed code sites are checked before installing any hook. All address
 * operands here are relocation-independent prologues / instruction bytes. */
static int wd7_signatures(void){
 static const BYTE cast_sig[]={0x55,0x8b,0xec,0x83,0xe4,0xf0,0x83,0xec,0x6c,0x8b,0x41,0x6c};
 static const BYTE filter_sig[]={0x8b,0x44,0x24,0x0c,0x8b,0x54,0x24,0x08,0x56,0x57,0x8b,0xf9};
 static const BYTE rigid_sig[]={0x55,0x8b,0xec,0x83,0xe4,0xf0,0x83,0xec,0x68,0x80,0x7d,0x14,0x00};
 static const BYTE sphere_sig[]={0xd9,0x44,0x24,0x04,0x8b,0xc1,0xd9,0x58,0x10,0x66,0xc7,0x40,0x06,0x01,0x00,0xc7,0x40,0x08,0,0,0,0,0xc7,0x40,0x0c,3,0,0,0};
 return guide72_signature(g_kbm1_base+0x651db0,sphere_sig,sizeof(sphere_sig))&&
 kbm1_u32(g_kbm1_base+0xbcb12c+0x10)==g_kbm1_base+0x6521b0&&
 kbm1_u32(g_kbm1_base+0x651dcf)==g_kbm1_base+0xbcb12c&&
 guide72_signature(g_kbm1_base+0x6a6200,cast_sig,sizeof(cast_sig))&&
 guide72_signature(g_kbm1_base+0x217990,filter_sig,sizeof(filter_sig))&&
 guide72_signature(g_kbm1_base+0x216060,rigid_sig,sizeof(rigid_sig));
}
static DWORD wd7_adjust(WD1_DROP *r,DWORD sp){
 static const float ring[8][2]={{0,1},{.70710678f,.70710678f},{1,0},{.70710678f,-.70710678f},{0,-1},{-.70710678f,-.70710678f},{-1,0},{-.70710678f,.70710678f}};
 static const float back_steps[8]={0.f,.3f,.6f,.9f,1.2f,1.5f,1.8f,2.1f};
 __declspec(align(16)) DWORD col[16];
 __declspec(align(16)) float tr[16];
 __declspec(align(16)) WD7_COLLECTOR sweep,overlap;
 float p[3],chosen[3],v[3],end[3],h,dx,dz,back,nx=0,nz=0,score=-1000.f,cx=0,cz=0,closest=10.f,tx,tz,y;DWORD i,j,pass,component,body,shape,manager,world,filter,pc,pw,ph,other,oc,ob;
 int a,b;DWORD live=kbm1_u32(g_kbm1_base+0xe79074);
 r->wd7_status=1;
 if(r->stage!=2||r->authority!=1||r->slot>=2||!r->query_seen||live!=r->world||
 !guide72_range(live,0x10e,0)||*(BYTE*)(ULONG_PTR)(live+0x10d)!=1||
 !guide72_range(sp+0x3c,24,1)||!guide72_range(sp+0xc4,48,1))return 0;
 r->wd7_status=2;
 for(i=0;i<3;i++){
  p[i]=wd7_float(r->pawn_pos[i]);chosen[i]=wd7_float(kbm1_u32(sp+0xe8+i*4));
  v[i]=wd7_float(kbm1_u32(sp+0x48+i*4));
  if(!wd7_finite(p[i])||!wd7_finite(chosen[i])||!wd7_finite(v[i]))return 0;
  if(chosen[i]-p[i]>3||p[i]-chosen[i]>3)return 0;
 }
 h=v[0]*v[0]+v[2]*v[2];if(!wd7_finite(h)||h>2500||chosen[1]-p[1]<.25f)return 0;
 r->wd16_vertical=h<.04f;
 /* Never normalize a zero/denormal horizontal vector. */
 dx=dz=0;if(h>=.000001f){h=wd7_sqrt(h);dx=v[0]/h;dz=v[2]/h;}
 r->wd7_status=3;
 component=kbm1_resolve(kbm1_u32(r->weapon+0xa0),0x1c);
 if(!component)return 0;r->wd7_component_vt=kbm1_u32(component);
 /* Only the verified RigidBodyGlue layout, never an untyped offset guess. */
 if(r->wd7_component_vt!=g_kbm1_base+0xb309cc)return 0;
 body=kbm1_u32(component+0x18);if(!guide72_range(body,0x50,0))return 0;
 shape=kbm1_u32(body+0x10);if(!guide72_range(shape,16,0))return 0;
 r->wd7_shape=kbm1_u32(shape+12);r->wd7_filter=kbm1_u32(body+0x2c);
 /* The cast dispatcher has 32 shape-type slots. */
 if(r->wd7_shape>=32)return 0;
 r->wd7_status=4;
 manager=kbm1_u32(g_kbm1_base+0xe790c4);if(!guide72_range(manager,0x158,0))return 0;
 world=kbm1_u32(manager+0x154);if(!guide72_range(world,0x74,0))return 0;
 filter=kbm1_u32(world+0x6c);if(!guide72_range(filter,0xb4,0))return 0;
 /* Verified retail filter only: reads mask/shape data, not cloned owner. */
 if(kbm1_u32(filter)!=g_kbm1_base+0xb30bcc||kbm1_u32(filter+8)!=g_kbm1_base+0xb30bc0)return 0;
 pc=kbm1_resolve(kbm1_u32(r->pawn+0xa0),0x4c);if(!pc)return 0;
 pw=kbm1_u32(pc+0x48);if(!guide72_range(pw,0x34,0))return 0;
 ph=kbm1_u32(pw+0x30);if(!guide72_range(ph,0x40,0)||kbm1_u32(ph+8)!=world)return 0;
 r->wd8_pawn_root=ph+0x10;r->wd8_pawn_filter=kbm1_u32(ph+0x2c);
 /* Identify the other carried weapon for logs only; it remains collidable. */
 other=kbm1_resolve(kbm1_u32(r->pawn+0x838+(1-r->slot)*4),0x450);
 if(other&&other!=r->weapon&&kbm1_u32(other+0x44c)==r->bid){
  oc=kbm1_resolve(kbm1_u32(other+0xa0),0x1c);
  if(oc&&kbm1_u32(oc)==g_kbm1_base+0xb309cc){
   ob=kbm1_u32(oc+0x18);
   if(guide72_range(ob,0x50,0))r->wd8_other_root=ob+0x10;
  }
 }
 /* A held weapon may not yet be registered; another nonzero world is invalid. */
 if(kbm1_u32(body+8)&&kbm1_u32(body+8)!=world)return 0;
 r->wd7_status=5;
 mem_zero(col,sizeof(col));for(i=0;i<12;i++)col[i]=kbm1_u32(body+0x10+i*4);
 col[1]=0xffffffffUL;col[3]=0; /* root CdBody, no parent/child key */
 for(i=0;i<16;i++)tr[i]=0;
 for(i=0;i<3;i++)for(j=0;j<3;j++){
  tr[i*4+j]=wd7_float(kbm1_u32(sp+0xc4+(i*3+j)*4));
  if(!wd7_finite(tr[i*4+j]))return 0;
 }
 tr[12]=p[0];tr[13]=chosen[1];tr[14]=p[2];tr[15]=1;
 for(i=0;i<3;i++)r->wd7_origin[i]=wd7_bits(tr[12+i]);
 end[0]=tr[12]+dx*.85f;end[1]=tr[13]-(dx==0&&dz==0?.04f:0.f);end[2]=tr[14]+dz*.85f;
 wd7_collector(&sweep,ph+0x10,body+0x10);wd7_collector(&overlap,ph+0x10,body+0x10);
 wd7_cast(world,col,tr,end,&sweep,&overlap);
 wd8_cast_log(r,0,tr,end,&sweep,&overlap);
 r->wd7_sweeps=1;r->wd7_hits=sweep.kept;r->wd7_initial=overlap.kept;
 a=wd7_wall(&sweep,dx,dz,0,r->wd7_hit);b=wd7_wall(&overlap,dx,dz,1,r->wd7_hit);
 if(r->wd16_vertical&&b==0)b=wd16_vertical_wall(&overlap,r->wd7_hit);
 if(a<0||b<0){r->wd7_status=6;return 0;}
 if(!a&&!b){r->wd7_status=7;return 0;}
 r->wd7_status=8;
 /* WD15 passes 0..2 are unchanged for useful headings. Extra passes
  * run only when those fail: contact-to-pawn at original height, backward
  * at +2.35 Y, contact-to-pawn at +2.35 Y. WD18 adds two final
  * passes along a verified rejected-transit wall normal. WD20 finally checks
  * eight compass headings at .9/1.5/2.1, at original and raised height.
  * Earlier successful placements keep their ordering. Max 112 trials / 449 casts. */
 wd15_inward(&sweep,p,&nx,&nz,&score,0);
 wd15_inward(&overlap,p,&nx,&nz,&score,1);
 wd16_contact_direction(&sweep,p,&cx,&cz,&closest,0);
 wd16_contact_direction(&overlap,p,&cx,&cz,&closest,1);
 for(pass=0;pass<24;pass++){
  y=chosen[1];
  if(pass<3){
   tx=pass?nx:-dx;tz=pass?nz:-dz;
   if(pass&&score==-1000.f)continue;
   if(pass==0&&dx==0&&dz==0)continue;
   if(pass==1&&nx*(-dx)+nz*(-dz)>.995f)continue;
   if(pass==2){y=p[1]+1.75f;if(y<=chosen[1]+.1f)continue;}
  }else if(pass<6){
   if(pass==4){tx=-dx;tz=-dz;if(dx==0&&dz==0)continue;}
   else{if(closest==10.f)continue;tx=cx;tz=cz;}
   if(pass>=4){y=p[1]+2.35f;if(y<=chosen[1]+.1f)continue;}
  }
  if(pass>=6&&pass<8){
   if(!r->wd18_found)continue;
   tx=wd7_float(r->wd18_dx);tz=wd7_float(r->wd18_dz);
   if(pass==7){y=p[1]+2.35f;if(y<=chosen[1]+.1f)continue;}
  }
  if(pass>=8){
   tx=ring[(pass-8)%8][0];tz=ring[(pass-8)%8][1];
   if(pass>=16){y=p[1]+2.35f;if(y<=chosen[1]+.1f)continue;}
  }
  for(i=0;i<8;i++){
  if(pass>=8&&i!=3&&i!=5&&i!=7)continue;
  back=back_steps[i];tr[12]=p[0]+tx*back;tr[13]=y;tr[14]=p[2]+tz*back;
  end[0]=tr[12];end[1]=tr[13]-.04f;end[2]=tr[14];
  wd7_collector(&sweep,ph+0x10,body+0x10);wd7_collector(&overlap,ph+0x10,body+0x10);
  wd7_cast(world,col,tr,end,&sweep,&overlap);
  wd8_cast_log(r,r->wd7_sweeps,tr,end,&sweep,&overlap);++r->wd7_sweeps;
  ++r->wd15_trials;if(pass>=3&&pass<6)++r->wd16_extra_trials;
  if(pass>=6&&pass<8)++r->wd18_trials;
  if(pass>=8)++r->wd20_trials;
  if(!wd7_clear(&sweep,&overlap)||!wd15_contacts_valid(&overlap,1))continue;
  if(!wd15_path(r,world,col,tr,p,ph+0x10,body+0x10,&sweep,&overlap))continue;
  if(!wd15_support(r,world,col,tr,ph+0x10,body+0x10,&sweep,&overlap))continue;
  /* Atomically commit only existing native release arguments. No inventory,
   * body/shape fields, global gravity, player movement or render timing. */
  for(j=0;j<3;j++){
   *(DWORD*)(ULONG_PTR)(sp+0xe8+j*4)=wd7_bits(tr[12+j]);
   *(DWORD*)(ULONG_PTR)(sp+0x48+j*4)=wd7_bits(j==1?-1.f:0.f);
   *(DWORD*)(ULONG_PTR)(sp+0x3c+j*4)=0;
  }
  r->wd7_status=9;r->wd7_back=wd7_bits(back);r->wd16_pass=pass;return 1;
  }
 }
 return 0;
}
