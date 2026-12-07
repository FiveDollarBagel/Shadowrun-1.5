/* WD20: only the small transit probe may disregard ONE loose item already
 * overlapping its start. This is not a physics filter change. Full-weapon
 * placement and floor casts still retain every contact. The collision group
 * is only a table lookup hint: verify handle, entity, glue, body and world all
 * round-trip to this exact root. Unknown/static/owned/removing bodies reject.
 */
static int wd20_loose_item(DWORD root,DWORD world){
 DWORD filter,index,entry,id,obj,comp,body,shape;
 if(root<16||!guide72_range(root-16,0x1a0,0))return 0;
 body=root-16;filter=kbm1_u32(root+0x1c);
 if((filter&0xffffUL)!=0x000eUL||kbm1_u32(body+8)!=world)return 0;
 index=filter>>16;entry=g_kbm1_base+0xde8cf0UL+index*8;
 if(!index||!guide72_range(entry,8,0))return 0;
 id=kbm1_u32(entry+4);if((id&0xffffUL)!=index)return 0;
 obj=kbm1_resolve(id,0x450);
 if(!obj||kbm1_u32(obj+4)!=id||kbm1_u32(obj+0x44c)||
    (kbm1_u32(obj+0x28)&8))return 0;
 comp=kbm1_resolve(kbm1_u32(obj+0xa0),0x1c);
 if(!comp||kbm1_u32(comp)!=g_kbm1_base+0xb309cc||kbm1_u32(comp+0x18)!=body)return 0;
 shape=kbm1_u32(root);
 if(!guide72_range(shape,16,0)||kbm1_u32(shape+12)!=8||
    kbm1_u32(body+0xa0)!=g_kbm1_base+0xbe8f8c||
    *(BYTE*)(ULONG_PTR)(body+0xa8)!=4)return 0;
 return 1;
}
static int wd20_start_item(WD1_DROP *r,DWORD world,const float *tr,
 WD7_COLLECTOR *sweep,WD7_COLLECTOR *overlap){
 DWORD root,i,j,k;float n,d,delta,distance;WD7_COLLECTOR *c;int touching=0;
 if(sweep->invalid||overlap->invalid||!overlap->kept||
    sweep->kept>16||overlap->kept>16)return 0;
 root=overlap->hits[0][10];
 if(root==overlap->ignore_a||root==overlap->ignore_b||!wd20_loose_item(root,world))return 0;
 for(k=0;k<2;k++){
  c=k?overlap:sweep;
  for(i=0;i<c->kept;i++){
   if(c->hits[i][10]!=root)return 0;
   for(j=0;j<8;j++)if(!wd7_finite(wd7_float(c->hits[i][j])))return 0;
   n=0;for(j=4;j<7;j++)n+=wd7_float(c->hits[i][j])*wd7_float(c->hits[i][j]);
   if(n<.9f||n>1.1f)return 0;
   d=wd7_float(c->hits[i][7]);
   if(!k){if(d<0||d>1)return 0;}
   else{
    if(d<-.25f||d>.025f)return 0;
    distance=0;for(j=0;j<3;j++){delta=tr[12+j]-wd7_float(c->hits[i][j]);distance+=delta*delta;}
    if(!wd7_finite(distance)||distance>.0625f)return 0;
    touching=1;
   }
  }
 }
 if(!touching)return 0;
 ++r->wd20_paths;r->wd20_root=root;return 1;
}
