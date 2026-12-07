/* Widen the first-person model only for the duration of its indexed draw.
   Vertex/index counts and buffer placement vary between weapon assets. */
typedef DWORD (__attribute__((thiscall)) *ARM_INDEXED)(void*,DWORD,DWORD,DWORD,DWORD,DWORD);
typedef LONG (STDCALL *ARM_CONSTANTS)(void*,DWORD,float*,DWORD);
typedef LONG (STDCALL *ARM_STREAM)(void*,DWORD,void**,DWORD*,DWORD*);
typedef DWORD (STDCALL *ARM_RELEASE)(void*);
typedef LONG (STDCALL *ARM_GET_DECL)(void*,void**);
typedef struct {WORD stream,offset; BYTE type,method,usage,index;} ARM_ELEMENT;
typedef LONG (STDCALL *ARM_DECL_ELEMENTS)(void*,ARM_ELEMENT*,DWORD*);
static DWORD kbm1_u32(DWORD);
static DWORD arm_restore_error;

#include "arm_lens.inc"
static float arm_dot(const float *a,const float *b){
    return a[0]*b[0]+a[1]*b[1]+a[2]*b[2];
}
/* Material draws can use a different camera angle for each weapon. Only match
   a perspective basis and reject a draw that matches the world camera. */
static float arm_matrix(const float *m){
    float x2=arm_dot(m,m),y2=arm_dot(m+4,m+4),w2=arm_dot(m+12,m+12);
    if(!(w2>.001f && w2<1000.f && x2>.001f && y2>.001f))return 0.f;
    float xw=arm_dot(m,m+12),yw=arm_dot(m+4,m+12),xy=arm_dot(m,m+4);
    if(!(xw*xw<.000004f*x2*w2 && yw*yw<.000004f*y2*w2 && xy*xy<.000004f*x2*y2))return 0.f;
    ARM_CAMERAS live=arm_cameras();
    if(arm_same_focal(x2,w2,live.world.focal) && arm_same_depth(m,live.world))return 0.f;
    float dz=m[11]-m[15];
    int recorded_depth=dz>-.17f && dz<-.09f;
    for(int i=0;i<3 && recorded_depth;++i){
        float diff=m[8+i]-m[12+i];
        recorded_depth=diff>-.0001f && diff<.0001f;
    }
    if(arm_same_focal(x2,w2,live.weapon.focal) && (arm_same_depth(m,live.weapon) || recorded_depth))
        return live.weapon.focal;
    /* Preserve the successful 70-degree preview when the game has not yet
       supplied the next weapon projection, using the captured depth signature. */
    const float captured_focal=1.428148007f;
    if(recorded_depth && arm_same_focal(x2,w2,captured_focal))return captured_focal;
    return 0.f;
}
static float arm_scale(int degrees,float focal){
    if(degrees<=85)return 1.0f;
    if(degrees>120)degrees=120;
    /* tan(offset/2) over [0,7.5 degrees], followed by the addition formula
       for the equipped weapon's focal length, cot(native angle / 2). */
    float a=(float)(degrees-85)*0.003739991254f;
    float aa=a*a;
    float t=a*(1.0f+aa*(1.0f/3.0f+aa*(2.0f/15.0f+aa*(17.0f/315.0f))));
    if(t>=focal)return 1.0f; /* Avoid crossing a 180-degree projection. */
    return (1.0f-t/focal)/(1.0f+focal*t);
}
/* A weapon with a different packing can still have the same model semantics.
   Look for object-space position plus a surface normal or a skinning input.
   The 65 entries include the D3D9 maximum declaration and its END element. */
static int arm_model_declaration(void *dev,void **v){
    void *decl=0;
    if(((ARM_GET_DECL)v[88])(dev,&decl)<0 || !decl)return 0;
    ARM_ELEMENT elements[65];DWORD n=65;
    void **methods=*(void***)decl;
    LONG hr=((ARM_DECL_ELEMENTS)methods[4])(decl,elements,&n);
    ((ARM_RELEASE)methods[2])(decl);
    if(hr<0 || n<2 || n>65)return 0;
    int pos=0,surface=0;
    for(DWORD i=0;i<n;++i){
        const ARM_ELEMENT *e=&elements[i];
        if(e->stream==0xff && e->type==17)return pos && surface;
        if(e->index!=0 || e->type==17)continue;
        if(e->stream==0 && e->usage==0)pos=1; /* POSITION */
        if(e->usage==3 || e->usage==1 || e->usage==2)surface=1; /* NORMAL, BLENDWEIGHT, BLENDINDICES */
    }
    return 0;
}
static int arm_stream_matches(void *dev,void **v){
    void *stream=0;DWORD offset=0,stride=0;
    if(((ARM_STREAM)v[101])(dev,0,&stream,&offset,&stride)<0 || !stream)return 0;
    ((ARM_RELEASE)(*(void***)stream)[2])(stream);
    return stride!=0 && (stride==36 || arm_model_declaration(dev,v));
}
static DWORD __attribute__((fastcall,noinline)) arm_model_draw(void *self,void *unused,DWORD type,DWORD first,DWORD vertices,DWORD start,DWORD count){
    ARM_INDEXED native=(ARM_INDEXED)(ULONG_PTR)(g_fov_base+0x132010);
    DWORD caller=(DWORD)(ULONG_PTR)__builtin_return_address(0)-g_fov_base;
    int restore_failed=__atomic_load_n(&arm_restore_error,__ATOMIC_RELAXED);
    int degrees=g_fov_degrees;
    if(restore_failed || degrees<=85 || (caller!=0x163260 && caller!=0x1631da) ||
       (type!=4 && type!=5) || !vertices || !count)
        return native(self,type,first,vertices,start,count);
    void *dev=((void**)self)[1];void **v=*(void***)dev;
    float m[16],adjusted[8];
    if(((ARM_CONSTANTS)v[95])(dev,0,m,4)<0){
        return native(self,type,first,vertices,start,count);
    }
    float focal=arm_matrix(m);
    if(!focal){
        return native(self,type,first,vertices,start,count);
    }
    if(!arm_stream_matches(dev,v)){
        return native(self,type,first,vertices,start,count);
    }
    float scale=arm_scale(degrees,focal);
    if(scale==1.f)return native(self,type,first,vertices,start,count);
    for(int i=0;i<8;++i)adjusted[i]=m[i]*scale;
    ARM_CONSTANTS set=(ARM_CONSTANTS)v[94];
    if(set(dev,0,adjusted,2)<0){
        return native(self,type,first,vertices,start,count);
    }
    DWORD result=native(self,type,first,vertices,start,count);
    if(set(dev,0,m,2)<0){
        if(set(dev,0,m,2)<0){
            __atomic_store_n(&arm_restore_error,1,__ATOMIC_RELAXED);
        }
    }
    return result;
}
static void arm_model_install(void){
    const DWORD vtables[]={0xb27bc0,0xb29a98,0xb3a378};
    const BYTE dispatch[]={0x8b,0xcf,0xff,0xd2};
    const BYTE adapter[]={0x8b,0x41,0x04,0x8b,0x49,0x08,0x8b,0x10,0x8b,0x92,0x48,0x01,0x00,0x00};
    if(!pVirtualProtect || !guide72_signature(g_fov_base+0x1631d6,dispatch,sizeof(dispatch)) ||
       !guide72_signature(g_fov_base+0x16325c,dispatch,sizeof(dispatch)) ||
       !guide72_signature(g_fov_base+0x132010,adapter,sizeof(adapter)))return;
    DWORD *slots[3],old[3],tmp;
    for(int i=0;i<3;++i){
        slots[i]=(DWORD*)(ULONG_PTR)(g_fov_base+vtables[i]+0x2c);
        if(!guide72_range((DWORD)(ULONG_PTR)slots[i],4,0)||*slots[i]!=g_fov_base+0x132010)return;
    }
    for(int i=0;i<3;++i){
        if(!pVirtualProtect(slots[i],4,0x04,&old[i])){
            while(i){--i;pVirtualProtect(slots[i],4,old[i],&tmp);}
            return;
        }
    }
    for(int i=0;i<3;++i)__atomic_store_n(slots[i],(DWORD)(ULONG_PTR)arm_model_draw,__ATOMIC_RELEASE);
    for(int i=0;i<3;++i)pVirtualProtect(slots[i],4,old[i],&tmp);
}
