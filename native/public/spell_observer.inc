/* Strangle and Summon share one order builder with other projectile spells.
 * The registration belongs to these two vtables; only their two retail model
 * IDs are logged from the shared factory call. Every original call is forwarded. */
enum { SPELL_STRANGLE=1, SPELL_SUMMON=2 };
static const DWORD spell_tables[]={0,0xb579ac,0xb584fc};
static const DWORD spell_releases[]={0,0x46a790,0x479d20};

static DWORD spell_kind(void *self){
    DWORD vt=tree_field(self,0);
    if(vt==tree_native+spell_tables[SPELL_STRANGLE])return SPELL_STRANGLE;
    if(vt==tree_native+spell_tables[SPELL_SUMMON])return SPELL_SUMMON;
    return 0;
}
static void spell_observe(DWORD stage,void *self,DWORD detail){
    DWORD kind=spell_kind(self);
    if(kind)tree_record(kind,stage,tree_field(self,4),tree_field(self,0x38),0,tree_field(self,0x28),detail);
}
static DWORD __thiscall spell_start(void *self){
    spell_observe(TREE_START,self,0);
    return ((TREE_ZERO)(tree_native+0x47db50))(self);
}
static DWORD __thiscall spell_strangle_release(void *self,void *position,void *aim){
    spell_observe(TREE_RELEASE,self,0);
    return ((TREE_TWO)(tree_native+spell_releases[SPELL_STRANGLE]))(self,position,aim);
}
static DWORD __thiscall spell_summon_release(void *self,void *position,void *aim){
    spell_observe(TREE_RELEASE,self,0);
    return ((TREE_TWO)(tree_native+spell_releases[SPELL_SUMMON]))(self,position,aim);
}
static DWORD __thiscall spell_order(void *self,void *position,void *aim){
    spell_observe(TREE_ORDER,self,0);
    return ((TREE_TWO)(tree_native+0x47c790))(self,position,aim);
}
static DWORD __thiscall spell_cancel(void *self){
    spell_observe(TREE_CANCEL,self,0);
    return ((TREE_ZERO)(tree_native+0x47efd0))(self);
}
static DWORD __thiscall spell_end(void *self,DWORD reason){
    spell_observe(TREE_END,self,reason&255);
    return ((TREE_ONE)(tree_native+0x47dd00))(self,reason);
}
static DWORD spell_model(void *order){
    DWORD lo=tree_field(order,8),hi=tree_field(order,12);
    if(lo==0xe7f19c9b && hi==0x62c14df2)return SPELL_STRANGLE;
    if(lo==0xbb998a32 && hi==0x96feafc4)return SPELL_SUMMON;
    return 0;
}
static DWORD CDECL spell_factory(void *order,void *entity,void *context){
    DWORD kind=spell_model(order);
    DWORD ability=0,caster=0,id=0;
    if(kind){
        ability=tree_field(order,0x68);
        caster=tree_field(order,0x6c);
        id=entity?tree_field(entity,4):0;
    }
    DWORD result=((TREE_FACTORY)(tree_native+0x4d5e60))(order,entity,context);
    if(kind)tree_record(kind,entity?TREE_ACCEPTED:TREE_EMPTY,ability,caster,id,0,result&255);
    return result;
}

__declspec(noinline) static int spell_install(DWORD base){
    DWORD *vt[2],*callback=(DWORD *)(base+0x47c7fc);
    DWORD old[2],code_old,discard,i;
    const DWORD slot[]={0xe4/4,0xc0/4,0xc8/4,0x74/4,0xec/4};
    /* The two vtable spans and the shared callback occupy three different pages. */
    for(i=0;i<2;i++){
        vt[i]=(DWORD *)(base+spell_tables[i+1]);
        if(!guide72_range((DWORD)vt[i],0xf0,0) || vt[i][slot[0]]!=base+0x47db50 ||
           vt[i][slot[1]]!=base+spell_releases[i+1] || vt[i][slot[2]]!=base+0x47c790 ||
           vt[i][slot[3]]!=base+0x47efd0 || vt[i][slot[4]]!=base+0x47dd00)return 0;
    }
    if(!guide72_range((DWORD)callback-1,7,0) || ((BYTE*)callback)[-1]!=0x68 ||
       *callback!=base+0x4d5e60 || ((BYTE*)callback)[4]!=0x6a || ((BYTE*)callback)[5]!=0)return 0;
    if(!pVirtualProtect(vt[0],0xf0,4,&old[0]))return 0;
    if(!pVirtualProtect(vt[1],0xf0,4,&old[1])){
        pVirtualProtect(vt[0],0xf0,old[0],&discard);return 0;
    }
    int success=0;
    if(pVirtualProtect(callback,4,0x40,&code_old)){
        *callback=(DWORD)spell_factory;
        if(g_guide72_flush((HANDLE)(ULONG_PTR)-1,callback,4)){
            for(i=0;i<2;i++){
                vt[i][slot[0]]=(DWORD)spell_start;
                vt[i][slot[1]]=i?(DWORD)spell_summon_release:(DWORD)spell_strangle_release;
                vt[i][slot[2]]=(DWORD)spell_order;vt[i][slot[3]]=(DWORD)spell_cancel;
                vt[i][slot[4]]=(DWORD)spell_end;
            }
            success=1;
        }else{
            *callback=base+0x4d5e60;
            g_guide72_flush((HANDLE)(ULONG_PTR)-1,callback,4);
        }
        pVirtualProtect(callback,4,code_old,&discard);
    }
    pVirtualProtect(vt[1],0xf0,old[1],&discard);
    pVirtualProtect(vt[0],0xf0,old[0],&discard);
    return success;
}
