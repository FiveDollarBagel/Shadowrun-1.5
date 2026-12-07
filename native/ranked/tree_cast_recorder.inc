/* Dedicated projectile spell observer. The game owns all decisions and object lifetimes. */
typedef DWORD (__thiscall *TREE_ZERO)(void *);
typedef DWORD (__thiscall *TREE_ONE)(void *,DWORD);
typedef DWORD (__thiscall *TREE_TWO)(void *,void *,void *);
typedef DWORD (CDECL *TREE_FACTORY)(void *,void *,void *);
enum TREE_STAGE {TREE_START,TREE_RELEASE,TREE_ORDER,TREE_CANCEL,TREE_END,
                 TREE_EMPTY,TREE_ACCEPTED,TREE_REJECTED};
typedef struct {DWORD kind,stage,tick,ability,caster,seed,state,detail;} TREE_EVENT;
static TREE_EVENT tree_events[256];
static volatile DWORD tree_lock,tree_dropped,tree_installing;
static DWORD tree_first,tree_count,tree_native;

static void tree_record(DWORD kind,DWORD stage,DWORD ability,DWORD caster,DWORD seed,DWORD state,DWORD detail){
    TREE_EVENT *item;
    if(__sync_lock_test_and_set(&tree_lock,1)){__sync_fetch_and_add(&tree_dropped,1);return;}
    if(tree_count<256){
        item=&tree_events[(tree_first+tree_count++)&255];
        item->kind=kind;item->stage=stage;item->tick=pGetTickCount();item->ability=ability;
        item->caster=caster;item->seed=seed;item->state=state;item->detail=detail;
    }else __sync_fetch_and_add(&tree_dropped,1);
    __sync_lock_release(&tree_lock);
}
static DWORD tree_field(void *object,DWORD offset){return *(DWORD *)((BYTE *)object+offset);}
static void tree_phase(DWORD stage,void *ability,DWORD detail){
    tree_record(0,stage,tree_field(ability,4),tree_field(ability,0x38),0,tree_field(ability,0x28),detail);
}
static DWORD __thiscall tree_start(void *self){
    tree_phase(TREE_START,self,0);return ((TREE_ZERO)(tree_native+0x47db50))(self);
}
static DWORD __thiscall tree_release(void *self,void *position,void *aim){
    tree_phase(TREE_RELEASE,self,0);return ((TREE_TWO)(tree_native+0x47d080))(self,position,aim);
}
static DWORD __thiscall tree_order(void *self,void *position,void *aim){
    tree_phase(TREE_ORDER,self,0);return ((TREE_TWO)(tree_native+0x46dfb0))(self,position,aim);
}
static DWORD __thiscall tree_cancel(void *self){
    tree_phase(TREE_CANCEL,self,0);return ((TREE_ZERO)(tree_native+0x46dd90))(self);
}
static DWORD __thiscall tree_end(void *self,DWORD reason){
    tree_phase(TREE_END,self,reason&255);return ((TREE_ONE)(tree_native+0x47dd00))(self,reason);
}
static DWORD CDECL tree_factory(void *order,void *entity,void *context){
    DWORD ability=tree_field(order,0x68),caster=tree_field(order,0x6c),seed=entity?tree_field(entity,4):0;
    DWORD result=((TREE_FACTORY)(tree_native+0x4d5e60))(order,entity,context);
    tree_record(0,!entity?TREE_EMPTY:((result&255)?TREE_ACCEPTED:TREE_REJECTED),ability,caster,seed,0,result&255);
    return result;
}
#include "spell_observer.inc"
static const char *const tree_stage_name[]={"windup","release","seed_routine","cancel_requested","cast_end",
                                            "factory_empty","factory_accepted","factory_rejected"};
__declspec(noinline) static void tree_flush(void){
    TREE_EVENT batch[32];DWORD i,n,lost;char line[232],*p;
    if(!tree_native || __sync_lock_test_and_set(&tree_lock,1))return;
    n=tree_count<32?tree_count:32;
    for(i=0;i<n;i++)batch[i]=tree_events[(tree_first+i)&255];
    tree_first=(tree_first+n)&255;tree_count-=n;
    lost=__sync_lock_test_and_set(&tree_dropped,0);
    __sync_lock_release(&tree_lock);
    if(lost){p=m109_cat(line,"TREECAST gap shared_spell_ring=1 dropped=");p=m109_hex(p,lost);*p=0;m109_atomic_line(line);}
    for(i=0;i<n;i++){
        TREE_EVENT *r=&batch[i];
        if(r->kind){
            const char *stage=tree_stage_name[r->stage];
            if(r->stage==TREE_ORDER)stage="order";
            if(r->stage==TREE_ACCEPTED)stage="factory_object";
            p=m109_cat(line,r->kind==SPELL_STRANGLE?"SPELLCAST spell=strangle stage=":"SPELLCAST spell=summon stage=");
            p=m109_cat(p,stage);
        }else{p=m109_cat(line,"TREECAST stage=");p=m109_cat(p,tree_stage_name[r->stage]);}
        p=m109_cat(p," tick=");p=m109_hex(p,r->tick);p=m109_cat(p," ability=");p=m109_hex(p,r->ability);
        p=m109_cat(p," caster=");p=m109_hex(p,r->caster);p=m109_cat(p,r->kind?" object=":" seed=");p=m109_hex(p,r->seed);
        p=m109_cat(p," state=");p=m109_hex(p,r->state);p=m109_cat(p," detail=");p=m109_hex(p,r->detail);
        *p=0;m109_atomic_line(line);
    }
}
__declspec(noinline) static void __thiscall tree_install(DWORD base){
    DWORD *vt=(DWORD *)(base+0xb57ae4),*callback=(DWORD *)(base+0x46e030);
    DWORD table_old,code_old,discard;
    if(tree_native || __sync_lock_test_and_set(&tree_installing,1))return;
    if(!base || !pGetTickCount || !g_guide72_flush || !pVirtualProtect ||
       !guide72_range((DWORD)vt,0xf0,0) || !guide72_range((DWORD)callback-1,7,0) ||
       vt[0xe4/4]!=base+0x47db50 || vt[0xc0/4]!=base+0x47d080 || vt[0xc8/4]!=base+0x46dfb0 ||
       vt[0x74/4]!=base+0x46dd90 || vt[0xec/4]!=base+0x47dd00 ||
       ((BYTE *)callback)[-1]!=0x68 || *callback!=base+0x4d5e60 || ((BYTE *)callback)[4]!=0x6a ||
       ((BYTE *)callback)[5]!=0 || !pVirtualProtect(vt,0xf0,4,&table_old))goto disabled;
    if(!pVirtualProtect(callback,4,0x40,&code_old)){pVirtualProtect(vt,0xf0,table_old,&discard);goto disabled;}
    tree_native=base;
    *callback=(DWORD)tree_factory;
    if(!g_guide72_flush((HANDLE)(ULONG_PTR)-1,callback,4)){
        *callback=base+0x4d5e60;
        g_guide72_flush((HANDLE)(ULONG_PTR)-1,callback,4);
        pVirtualProtect(callback,4,code_old,&discard);pVirtualProtect(vt,0xf0,table_old,&discard);
        goto disabled;
    }
    vt[0xe4/4]=(DWORD)tree_start;vt[0xc0/4]=(DWORD)tree_release;vt[0xc8/4]=(DWORD)tree_order;
    vt[0x74/4]=(DWORD)tree_cancel;vt[0xec/4]=(DWORD)tree_end;
    pVirtualProtect(callback,4,code_old,&discard);pVirtualProtect(vt,0xf0,table_old,&discard);
    m109_atomic_line("TREECAST recorder enabled");
    m109_atomic_line(spell_install(base)?"SPELLCAST recorder enabled":"SPELLCAST recorder unavailable");
    return;
disabled:
    m109_atomic_line("TREECAST recorder unavailable");
}
