/* WD6 candidate: satisfy rebound margins for all qualifying contacts in the
 * native drop sweep. Called AFTER retail placement fallback and BEFORE native
 * release setter. Change only X/Z launch velocity; preserve Y and transform.
 * At least 20% rebound from each selected plane; closest feasible velocity.
 * A single wall retains native tangential movement. Solo authority test first.
 * No world/shape/physics API calls and no persistent object-state writes.
 */
static int wd6_finite(float f){union{float f;DWORD u;}v;v.f=f;return (v.u&0x7f800000UL)!=0x7f800000UL;}
static float wd6_float(DWORD u){union{float f;DWORD u;}v;v.u=u;return v.f;}
static DWORD wd6_bits(float f){union{float f;DWORD u;}v;v.f=f;return v.u;}
static float wd6_sqrt(float x){float y;__asm{
 fld x
 fsqrt
 fstp y
}return y;}
/* Pick the closest feasible horizontal velocity without adding energy.
 * Candidate enumeration in 2D covers each active edge and pair of edges.
 * The reversed/scaled original is also feasible for all selected incoming
 * planes, providing a bounded fallback for nearly parallel contact normals. */
static void wd6_consider(float x,float z,const float normals[8][2],const float *targets,
 DWORD count,const float *v,float speed2,float *best,float *best_cost,int *found){
 DWORD i;float dx,dz,cost,speed;
 if(!wd6_finite(x)||!wd6_finite(z))return;
 speed=x*x+z*z;if(!wd6_finite(speed)||speed>speed2+.001f)return;
 for(i=0;i<count;i++)if(x*normals[i][0]+z*normals[i][1]<targets[i]-.00001f)return;
 dx=x-v[0];dz=z-v[2];cost=dx*dx+dz*dz;
 if(!wd6_finite(cost))return;
 if(!*found||cost<*best_cost){best[0]=x;best[2]=z;*best_cost=cost;*found=1;}
}
static DWORD wd6_adjust(WD1_DROP *r,DWORD sp){
 float p[3],start[3],chosen[3],v[3],out[3],normals[8][2],targets[8],point[3],n[3];
 float h2,len2,inv,dp,ds,along,ny,speed2,det,x,z,delta,best_cost=0;
 DWORD i,j,count=0,mask=0;int found=0;
 DWORD world=kbm1_u32(g_kbm1_base+0xe79074);
 if(r->stage!=2||r->authority!=1||r->slot>=2||!r->query_seen||!r->query_count||
    r->query_count!=r->contacts||r->contacts>8||world!=r->world||
    !guide72_range(world,0x10e,0)||*(BYTE*)(ULONG_PTR)(world+0x10d)!=1||
    !guide72_range(sp+0x48,12,1)||!guide72_range(sp+0xe8,12,0))return 0;
 for(i=0;i<3;i++){
  p[i]=wd6_float(r->pawn_pos[i]);start[i]=wd6_float(r->start[i]);
  chosen[i]=wd6_float(kbm1_u32(sp+0xe8+i*4));v[i]=wd6_float(kbm1_u32(sp+0x48+i*4));out[i]=v[i];
  if(!wd6_finite(p[i])||!wd6_finite(start[i])||!wd6_finite(chosen[i])||!wd6_finite(v[i]))return 0;
 }
 /* Verify the retail fallback actually put X/Z at the captured pawn origin.
  * Do not affect independent/death paths with a different chosen position. */
 if(chosen[0]-p[0]>.01f||p[0]-chosen[0]>.01f||chosen[2]-p[2]>.01f||p[2]-chosen[2]>.01f)return 0;
 speed2=v[0]*v[0]+v[2]*v[2];if(!wd6_finite(speed2)||speed2>2500.0f)return 0;
 for(i=0;i<r->contacts;i++){
  for(j=0;j<3;j++){
   point[j]=wd6_float(r->contact_words[i][j]);n[j]=wd6_float(r->contact_words[i][4+j]);
   if(!wd6_finite(point[j])||!wd6_finite(n[j]))return 0;
  }
  ny=n[1];len2=n[0]*n[0]+ny*ny+n[2]*n[2];
  if(len2<.9f||len2>1.1f||ny<-.25f||ny>.25f)continue;
  h2=n[0]*n[0]+n[2]*n[2];inv=1.0f/wd6_sqrt(h2);n[0]*=inv;n[2]*=inv;
  dp=(chosen[0]-point[0])*n[0]+(chosen[2]-point[2])*n[2];
  ds=(start[0]-point[0])*n[0]+(start[2]-point[2])*n[2];
  along=v[0]*n[0]+v[2]*n[2];
  /* Contact plane separates intended position from the corrected pawn-side
   * position. Local, front-facing, approximately upright wall only. No floor,
   * ceiling, distant wall, away-facing throw, or generic out-of-bounds rescue. */
  if(!wd6_finite(dp)||!wd6_finite(ds)||!wd6_finite(along))return 0;
  if(dp<.05f||dp>.65f||ds>-.01f||ds< -1.5f||along>=-.05f)continue;
  normals[count][0]=n[0];normals[count][1]=n[2];targets[count]=-.2f*along;count++;mask|=1UL<<i;
 }
 if(!count)return 0;
 /* Unlike WD3/WD5, each wall keeps its original 20% rebound requirement.
  * Resolving a diagonal surface must not erase clearance from another wall. */
 wd6_consider(-.2f*v[0],-.2f*v[2],normals,targets,count,v,speed2,out,&best_cost,&found);
 for(i=0;i<count;i++){
  along=v[0]*normals[i][0]+v[2]*normals[i][1];delta=targets[i]-along;
  wd6_consider(v[0]+delta*normals[i][0],v[2]+delta*normals[i][1],normals,targets,count,v,speed2,out,&best_cost,&found);
  for(j=0;j<i;j++){
   det=normals[i][0]*normals[j][1]-normals[j][0]*normals[i][1];
   if(det>-.00001f&&det<.00001f)continue;
   x=(targets[i]*normals[j][1]-targets[j]*normals[i][1])/det;
   z=(normals[i][0]*targets[j]-normals[j][0]*targets[i])/det;
   wd6_consider(x,z,normals,targets,count,v,speed2,out,&best_cost,&found);
  }
 }
 if(!found)return 0;
 /* Commit only two scalar launch arguments, after all checks pass. */
 *(DWORD*)(ULONG_PTR)(sp+0x48)=wd6_bits(out[0]);
 *(DWORD*)(ULONG_PTR)(sp+0x50)=wd6_bits(out[2]);
 return mask;
}
