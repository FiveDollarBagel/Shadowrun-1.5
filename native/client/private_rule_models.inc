/* Keys from the .07 game.toc. Keep both halves and a generation-tagged
 * resource handle. Resource lookup and modifications run under the game's
 * existing resource-cache locks. */
typedef struct { DWORD lo,hi,field; } RULE_ASSET;
static const RULE_ASSET rules_assets[]={
 {0xa012703a,0x27b1a65a,RULE_ELF},{0xc4417673,0xa3929173,RULE_ELF},
 {0x35355095,0x865442c8,RULE_DWARF},{0x6515bf5d,0xe454b9e0,RULE_DWARF},
 {0xca78991b,0xd95aca6e,RULE_HUMAN},{0x4d9afb2b,0x82b1c0db,RULE_HUMAN},
 {0x39748b81,0xd4c27886,RULE_TROLL},{0x880edfcd,0xa045a937,RULE_TROLL},
 {0xe71cc81f,0x38579228,RULE_PISTOL},{0xb058c2dc,0x1e7daa6f,RULE_SMG},
 {0x5c570025,0x7ce7c867,RULE_RIFLE},{0x37b59dd1,0x4477e0a1,RULE_SHOTGUN},
 {0xd2fba2d1,0x830e31ba,RULE_MINI},{0x95a76708,0x26c2cdd6,RULE_SNIPER},
 {0x3943fa21,0xeddf45af,RULE_ROCKET},{0x3650d8fb,0x50a5fe7b,RULE_ROCKET}
};
#define RULE_ASSETS (sizeof(rules_assets)/sizeof(rules_assets[0]))
static DWORD rules_resource_cont,rules_resource_tick;
static volatile DWORD rules_dirty;
static DWORD rules_asset_handles[RULE_ASSETS],rules_hp_original[8];
static DWORD rules_scope(void){
    if(g_dedicated_advert_active||g_remote_dedicated_active||!g_fov_base||pbw1_byte(g_fov_base+0x1542c0c))return 0;
    if(g_online_host_active&&g_host_sid_valid)return __atomic_load_n(&rules_owner_bits,__ATOMIC_ACQUIRE);
    DWORD guest=0;
    if(!g_online_host_active&&rules_guest_room(&guest))return guest;
    return 0;
}
static DWORD rules_setting(DWORD i){return __atomic_load_n(g_online_host_active?&rules_host.value[i]:&rules_client.value[i],__ATOMIC_ACQUIRE);}
static void rules_asset(DWORD index,DWORD obj,DWORD scope){
    DWORD field=rules_assets[index].field,handle=*(DWORD*)(obj+4);
    if(!handle||*(DWORD*)obj!=g_fov_base+(index<8?0xb4d6a4:0xb5dd1c))return;
    if(index>=8){__atomic_store_n(&rules_asset_handles[index],handle,__ATOMIC_RELEASE);return;}
    DWORD *hp=(DWORD*)(obj+0x98),wanted=scope?rules_setting(field):rules_fields[field].original;
    if(wanted!=rules_fields[field].original){
        if(rules_asset_handles[index]!=handle){rules_hp_original[index]=*hp;rules_asset_handles[index]=handle;}
        /* Exact positive integer-to-float encoding keeps native SIMD state intact. */
        DWORD exponent=31-__builtin_clz(wanted);
        *hp=((127+exponent)<<23)|((wanted<<(23-exponent))&0x7fffff);
        __atomic_fetch_or(&rules_dirty,1UL<<index,__ATOMIC_RELAXED);
    }else if(rules_dirty&(1UL<<index)){
        if(rules_asset_handles[index]==handle)*hp=rules_hp_original[index];
        rules_asset_handles[index]=0;
        __atomic_fetch_and(&rules_dirty,~(1UL<<index),__ATOMIC_RELAXED);
    }
}
static void STDCALL rules_asset_return(const DWORD *guid,DWORD obj){
    DWORD scope=rules_scope();if(!obj||(!(scope&(1UL<<17))&&!rules_dirty))return;
    for(DWORD i=0;i<RULE_ASSETS;i++)if(guid[0]==rules_assets[i].lo&&guid[1]==rules_assets[i].hi){
        rules_asset(i,obj,scope);return;
    }
}
__declspec(naked) static void rules_asset_wrap(void){__asm{
    pushfd
    pushad
    push ebx
    push ebp
    call rules_asset_return
    popad
    popfd
    mov esi,[esp+18h]
    add esi,0ch
    jmp dword ptr [rules_resource_cont]
}}
typedef void (__thiscall *RULE_CACHE_FIND)(DWORD*,DWORD,const DWORD*);
typedef DWORD (__thiscall *RULE_CACHE_GET)(DWORD);
typedef void (STDCALL *RULE_CACHE_UNLOCK)(DWORD);
static void rules_refresh_models(void){
    DWORD b=g_fov_base,scope=rules_scope(),now,manager;
    if(!rules_ready||(!rules_dirty&&!(scope&(1UL<<17))))return;
    now=pGetTickCount();if((DWORD)(now-rules_resource_tick)<150)return;
    rules_resource_tick=now;manager=pbw1_word(b+0xe7795c);if(!manager)return;
    for(DWORD i=0;i<RULE_ASSETS;i++){
        DWORD it[2],obj=0;
        if(!(scope&(1UL<<17))&&(i>=8||!(rules_dirty&(1UL<<i))))continue;
        ((RULE_CACHE_FIND)(b+0x9bc20))(it,manager,&rules_assets[i].lo);
        if(it[1]!=*(DWORD*)(it[0]+4))obj=((RULE_CACHE_GET)(b+0x9b1b0))(it[1]+0x18);
        if(obj)rules_asset(i,obj,scope);
        else if(i<8){rules_asset_handles[i]=0;__atomic_fetch_and(&rules_dirty,~(1UL<<i),__ATOMIC_RELAXED);}
        (*(RULE_CACHE_UNLOCK*)(b+0x158b28c))(it[0]+0x24);
        (*(RULE_CACHE_UNLOCK*)(b+0x158b278))(it[0]+0x0c);
    }
}
