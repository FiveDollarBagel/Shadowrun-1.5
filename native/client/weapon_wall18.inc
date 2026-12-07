/* WD18: a rejected transit can expose a useful wall face even when the
 * full-weapon edge contacts point along or across the boundary. Retain one
 * inward horizontal direction from the first usable transit. It is only a
 * candidate direction; all original full-shape/path/support tests still run.
 * Ignore invalid collectors, embedded starts, floor/ceiling normals, ambiguous
 * sides and contacts whose oriented normal does not oppose this transit.
 * Never overwrite the direction later, including during the added passes. */
static void wd18_direction(WD1_DROP *r,const float *tr,const float *end,
 WD7_COLLECTOR *sweep,WD7_COLLECTOR *overlap){
 DWORD i,j;float nx,nz,h,side,approach,fraction,best=2.f,x=0,z=0,delta,distance;
 if(r->wd18_found||!sweep->kept||!wd15_contacts_valid(sweep,0)||
    !wd15_contacts_valid(overlap,1))return;
 for(i=0;i<sweep->kept;i++){
  /* Radius .08 sphere: require the contact to be close to its swept center
   * at the reported fraction, allowing .2 for contact/tolerance differences.
   * Unrelated/remote points must not generate a fallback direction. */
  fraction=wd7_float(sweep->hits[i][7]);distance=0;
  for(j=0;j<3;j++){
   delta=tr[12+j]+(end[j]-tr[12+j])*fraction-wd7_float(sweep->hits[i][j]);
   distance+=delta*delta;
  }
  if(!wd7_finite(distance)||distance>.04f)continue;
  nx=wd7_float(sweep->hits[i][4]);nz=wd7_float(sweep->hits[i][6]);h=nx*nx+nz*nz;
  if(h<.4375f||h>1.1f)continue;
  side=(tr[12]-wd7_float(sweep->hits[i][0]))*nx+(tr[14]-wd7_float(sweep->hits[i][2]))*nz;
  if(!wd7_finite(side)||(side>=-.025f&&side<=.025f))continue;
  if(side<0){nx=-nx;nz=-nz;}
  approach=(end[0]-tr[12])*nx+(end[2]-tr[14])*nz;
  if(!wd7_finite(approach)||approach>=-.025f)continue;
  if(fraction>=best)continue;
  best=fraction;h=wd7_sqrt(h);x=nx/h;z=nz/h;
 }
 if(best==2.f)return;
 r->wd18_found=1;r->wd18_dx=wd7_bits(x);r->wd18_dz=wd7_bits(z);
 r->wd18_cast=r->wd7_sweeps-1;
}
