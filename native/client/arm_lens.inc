/* Called on the camera thread while the pass array belongs to the live camera.
   Publish values, never camera or weapon pointers, to the draw thread. */
typedef union {float f; DWORD u;} ARM_WORD;
typedef struct {float focal,depth_scale,depth_offset;} ARM_LENS;
typedef struct {ARM_LENS world,weapon;} ARM_CAMERAS;
static DWORD arm_camera_seq,arm_camera_words[6];

static ARM_LENS arm_read_lens(const float *p){
    ARM_LENS lens={0,0,0};
    if(!p || !(p[0]>.08f && p[0]<32.f) || p[15]!=0.f ||
       (p[11]!=1.f && p[11]!=-1.f))return lens;
    lens.focal=p[0];
    lens.depth_scale=p[10]/p[11];
    lens.depth_offset=p[14];
    return lens;
}
static void arm_camera_update(const float *passes,DWORD count){
    if(!passes)count=0;
    ARM_LENS world=arm_read_lens(count>=1?passes:0);
    ARM_LENS gun=arm_read_lens(count>=2?passes+24:0);
    ARM_WORD words[]={{world.focal},{world.depth_scale},{world.depth_offset},
                      {gun.focal},{gun.depth_scale},{gun.depth_offset}};
    DWORD seq=__atomic_load_n(&arm_camera_seq,__ATOMIC_SEQ_CST);
    if(seq&1)return;
    int i=0;
    while(i<6 && __atomic_load_n(&arm_camera_words[i],__ATOMIC_SEQ_CST)==words[i].u)++i;
    if(i==6 || !__atomic_compare_exchange_n(&arm_camera_seq,&seq,seq+1,0,__ATOMIC_SEQ_CST,__ATOMIC_SEQ_CST))return;
    for(i=0;i<6;++i)__atomic_store_n(&arm_camera_words[i],words[i].u,__ATOMIC_SEQ_CST);
    __atomic_store_n(&arm_camera_seq,seq+2,__ATOMIC_SEQ_CST);
}
static ARM_CAMERAS arm_cameras(void){
    ARM_CAMERAS empty={{0,0,0},{0,0,0}};
    DWORD seq=__atomic_load_n(&arm_camera_seq,__ATOMIC_SEQ_CST);
    if(seq&1)return empty;
    ARM_WORD w[6];
    for(int i=0;i<6;++i)w[i].u=__atomic_load_n(&arm_camera_words[i],__ATOMIC_SEQ_CST);
    if(seq!=__atomic_load_n(&arm_camera_seq,__ATOMIC_SEQ_CST))return empty;
    ARM_CAMERAS lenses={{w[0].f,w[1].f,w[2].f},{w[3].f,w[4].f,w[5].f}};
    return lenses;
}
static int arm_same_focal(float x2,float w2,float focal){
    float expected=w2*focal*focal;
    return focal>0.f && x2>expected*.996f && x2<expected*1.004f;
}
static int arm_same_depth(const float *m,ARM_LENS lens){
    if(!(lens.focal>0.f && lens.depth_scale>.8f && lens.depth_scale<1.2f &&
         lens.depth_offset<-.0001f && lens.depth_offset>-10.f))return 0;
    for(int i=0;i<4;++i){
        float actual=m[8+i]-lens.depth_scale*m[12+i];
        float delta=actual-(i==3?lens.depth_offset:0.f);
        float tolerance=i==3?.002f:.000025f;
        if(!(delta>-tolerance && delta<tolerance))return 0;
    }
    return 1;
}
