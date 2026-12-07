/* Settings belong to exactly one private XSession. Only the owner commits.
   A guest can mirror that owner's bounded values for local prediction. */
static DWORD rules_pending,rules_pending_tick;
static DWORD rules_read(DWORD *epoch){
    DWORD value;host_lock();*epoch=g_pbw2_epoch;value=rules_owner_bits;if(value)rules_edit=rules_host;else rules_defaults(&rules_edit);host_unlock();
    return value;
}
static void rules_cancel_create(void){
    host_lock();rules_pending=0;host_unlock();
}
static void rules_epoch_end(void){
    __atomic_store_n(&rules_owner_bits,0,__ATOMIC_RELEASE);rules_pending=0;
}
static void rules_epoch_start(void){
    DWORD value=host_now()-rules_pending_tick<60000?rules_pending:0;
    if(value)rules_host=rules_next;
    __atomic_store_n(&rules_owner_bits,value,__ATOMIC_RELEASE);rules_pending=0;
}
/* Password and match rules commit under the same admission lock. */
static int rules_commit_locked(int edit,DWORD epoch,DWORD bits){
    if(!rules_range(&rules_edit)||bits!=rules_flags(&rules_edit))return -2;
    if(edit&&(!host_is_owner()||!g_host_sid_valid||!epoch||epoch!=g_pbw2_epoch))return -2;
    if(bits){
        for(DWORD i=0;i<HOST_GRANTS;++i){
            if(g_host_legacy[i]||(g_host_grants[i].joined&&!g_host_grants[i].rule_key_valid))return -3;
        }
    }
    if(host_is_owner()&&g_host_sid_valid){
        for(DWORD i=0;i<RULE_COUNT;i++)__atomic_store_n(&rules_host.value[i],rules_edit.value[i],__ATOMIC_RELEASE);
        __atomic_store_n(&rules_owner_bits,bits,__ATOMIC_RELEASE);
    }
    else {rules_next=rules_edit;rules_pending=bits;rules_pending_tick=host_now();}
    return 1;
}
/* All checks here are integer reads of fixed game globals. No per-frame
   allocation, logging or lookup through an expired game-object pointer. */
static DWORD __attribute__((noinline)) rules_effective(void){
    DWORD b=g_fov_base, con=b+0x153e520;
    DWORD host=__atomic_load_n(&rules_owner_bits,__ATOMIC_ACQUIRE);
    DWORD guest=__atomic_load_n(&rules_guest_bits,__ATOMIC_ACQUIRE);
    if(!(host|guest)||!b||g_dedicated_advert_active||g_remote_dedicated_active||
       pbw1_byte(b+0x1542c0c)||pbw1_word(con)!=b+0xb3b784||
       pbw1_word(con+0x68)!=7)return 0;
    if(g_online_host_active&&pbw1_byte(con+0xaf8)==1&&
       pbw1_word(con+0xe00)&&pbw1_word(con+0xe00)==pbw1_word(con+0xca8))return host;
    if(guest&&rules_guest_room(&guest))return guest;
    return 0;
}
__declspec(naked) static void rules_query(void){__asm{
    push ecx
    push edx
    call rules_effective
    pop edx
    pop ecx
    ret
}}
#include "private_rule_models.inc"
#include "rule_ratios.inc"
#define PRIVATE_ROUND_SETTINGS 1
#include "round_timer.inc"
static __attribute__((target("no-sse,no-sse2,no-mmx"))) DWORD STDCALL rules_ratio(DWORD field){
    if(!(rules_effective()&(1UL<<17)))return 0x3f800000;
    DWORD n=rules_setting(field);
    if(n>1000)return 0x3f800000;
    return field==RULE_ACCURACY?rule_inverse[n]:rule_pct[n];
}
static DWORD rules_protect_cont,rules_damage_cont,rules_construct,rules_ess_cont,rules_ess_write,rules_spend_cont;
static DWORD rules_cash_cont,rules_ground_cont,rules_air_cont,rules_accuracy_cont,rules_ammo_original;
__declspec(naked) static void rules_protect(void){__asm{
    pushfd
    push eax
    call rules_query
    test al,1
    jnz unprotected
    pop eax
    popfd
    mov eax,[edi]
    mov edx,[eax+200h]
    mov ecx,edi
    call edx
    jmp dword ptr [rules_protect_cont]
unprotected:
    pop eax
    popfd
    fld1
    jmp dword ptr [rules_protect_cont]
}}
/* Native stack slot +1C is set only for a biped source. The controller's
   native is-human virtual returned by the game is used for remote players too. */
static int rules_human_source(DWORD pawn){
    if(!pawn)return 0;
    DWORD handle=*(DWORD*)(ULONG_PTR)(pawn+0xf90);
    DWORD table=g_fov_base+0xde8cf0+(handle&65535)*8;
    DWORD player=pbw1_word(table);
    return handle&&player&&pbw1_word(table+4)==handle&&pbw1_word(player)==g_fov_base+0xb4b874;
}
static __attribute__((target("no-sse,no-sse2,no-mmx"))) DWORD STDCALL rules_gun_ratio(DWORD model){
    if(!model)return 0x3f800000;
    DWORD id=*(DWORD*)(model+4);
    if(id)for(DWORD i=8;i<RULE_ASSETS;i++)
        if(__atomic_load_n(&rules_asset_handles[i],__ATOMIC_ACQUIRE)==id){
            DWORD field=rules_assets[i].field,amount=rules_setting(field);
            if(amount==rules_fields[field].original)return 0x3f800000;
            union {float ratio;DWORD bits;} result;
            result.ratio=(float)amount/(float)rules_fields[field].original;
            return result.bits;
        }
    return 0x3f800000;
}
__declspec(naked) static void rules_damage(void){__asm{
    pushfd
    pushad
    call rules_effective
    test eax,20010h
    jz done
    push eax
    push dword ptr [esp+44h] /* original +1C after flags, pushad and flags word */
    call rules_human_source
    add esp,4
    test eax,eax
    pop eax
    jz done
    test al,10h
    jz scaled
    mov eax,41200000h
    jmp apply
scaled:
    push RULE_DAMAGE
    call rules_ratio
apply:
    push eax
    push esi
    call rules_gun_ratio
    push eax
    fld dword ptr [esp+40h]
    fmul dword ptr [esp+4]
    fmul dword ptr [esp]
    add esp,8
    fstp dword ptr [esp+38h]
done:
    popad
    popfd
    lea ecx,[esp+44h]
    call dword ptr [rules_construct]
    jmp dword ptr [rules_damage_cont]
}}
__declspec(naked) static void rules_essence(void){__asm{
    pushfd
    push eax
    call rules_query
    test al,20h
    jz original
    pop eax
    popfd
    mov eax,[esp+0ch]
    mov ecx,[eax+65ch]
    sub ecx,esi
    sub ecx,ebx
    xorps xmm0,xmm0
    test ecx,ecx
    jle write_amount
    cvtsi2ss xmm0,ecx
write_amount:
    jmp dword ptr [rules_ess_write]
original:
    pop eax
    popfd
    movss xmm0,[edi+970h]
    jmp dword ptr [rules_ess_cont]
}}
/* Biped and srBiped share this native payment method. The tick refill
   alone leaves an interval in which consecutive accepted casts can drain
   the meter. Preserve its native affordability result, exhaustion handling
   and upkeep timer, including a refused or partially funded payment. */
__declspec(naked) static void rules_essence_spend(void){__asm{
    test bl,bl
    jz write_native
    cmp dword ptr [esp+1ch],0
    jle write_native
    cmp dword ptr [esp+1ch],7f800000h
    jae write_native
    push eax
    call rules_query
    test al,20h
    pop eax
    jz write_native
    movss xmm0,[esp+0ch]
write_native:
    cmp byte ptr [esi+92ch],0
    jmp dword ptr [rules_spend_cont]
}}
__declspec(naked) static void rules_cash(void){__asm{
    push eax
    call rules_query
    test al,40h
    pop eax
    jz cash_store
    cmp eax,99999
    jge cash_store
    mov eax,99999
cash_store:
    cmp byte ptr [esi+444h],0
    jmp dword ptr [rules_cash_cont]
}}
/* A successful shot already passed the native loaded-rounds check. Leave
   those rounds in the magazine and preserve the amount-consumed return ABI. */
__declspec(naked) static void rules_ammo(void){__asm{
    call rules_query
    test al,80h
    jz native
    mov eax,[esp+4]
    ret 8
native:
    jmp dword ptr [rules_ammo_original]
}}
/* These loads are inputs to the character solver's two horizontal target axes.
   They preserve jump impulse, gravity and external impulses. */
__declspec(naked) static void rules_ground(void){__asm{
    movss xmm0,[ebx+0ch]
    pushfd
    pushad
    push RULE_GROUND
    call rules_ratio
    push eax
    mulss xmm0,[esp]
    add esp,4
    popad
    popfd
    jmp dword ptr [rules_ground_cont]
}}
__declspec(naked) static void rules_air(void){__asm{
    movss xmm1,[ecx+0ch]
    pushfd
    pushad
    push RULE_AIR
    call rules_ratio
    push eax
    mulss xmm1,[esp]
    add esp,4
    popad
    popfd
    jmp dword ptr [rules_air_cont]
}}
__declspec(naked) static void rules_accuracy(void){__asm{
    pushfd
    pushad
    call rules_effective
    test eax,20000h
    jz leave_spread
    push edi
    call rules_human_source
    add esp,4
    test eax,eax
    jz leave_spread
    push RULE_ACCURACY
    call rules_ratio
    push eax
    fmul dword ptr [esp]
    add esp,4
leave_spread:
    popad
    popfd
    fstp dword ptr [esp+24h]
    xorps xmm0,xmm0
    jmp dword ptr [rules_accuracy_cont]
}}
typedef struct {DWORD rva,length;BYTE opcode,expect[12];void *handler;} RULE_PATCH;
static const RULE_PATCH rule_patches[]={
    {0x9d217,7,0xe9,{0x8b,0x74,0x24,0x18,0x83,0xc6,0x0c},rules_asset_wrap},
    {0x4ee233,12,0xe9,{0x8b,7,0x8b,0x90,0,2,0,0,0x8b,0xcf,0xff,0xd2},rules_protect},
    {0x4ee247,9,0xe9,{0x8d,0x4c,0x24,0x44,0xe8,0x40,0xcf,0xff,0xff},rules_damage},
    {0x3d63b6,8,0xe9,{0xf3,0x0f,0x10,0x87,0x70,9,0,0},rules_essence},
    {0x3d479f,7,0xe9,{0x80,0xbe,0x2c,9,0,0,0},rules_essence_spend},
    {0x38067d,7,0xe9,{0x80,0xbe,0x44,4,0,0,0},rules_cash},
    {0x22b64d,5,0xe9,{0xf3,0x0f,0x10,0x43,0x0c},rules_ground},
    {0x22b0cc,5,0xe9,{0xf3,0x0f,0x10,0x49,0x0c},rules_air},
    {0x493c7a,7,0xe9,{0xd9,0x5c,0x24,0x24,0x0f,0x57,0xc0},rules_accuracy},
    {0x491873,5,0xe8,{0xe8,0x98,0x19,0xfd,0xff},rules_ammo}
};
static void rules_install(void){
    DWORD b=g_fov_base,i,n=sizeof(rule_patches)/sizeof(rule_patches[0]);BYTE bytes[12];
    if(!g_host_installed||rules_ready)return;
    for(i=0;i<n;++i){
        const RULE_PATCH *p=&rule_patches[i];
        if(!guide72_signature(b+p->rva,p->expect,p->length)){
            host21_lobby_log("HOST RULES signature unavailable",p->rva,i,0,0);return;
        }
    }
    rules_resource_cont=b+0x9d21e;
    rules_protect_cont=b+0x4ee23f;rules_damage_cont=b+0x4ee250;rules_construct=b+0x4eb190;
    rules_ess_cont=b+0x3d63be;rules_ess_write=b+0x3d6434;rules_spend_cont=b+0x3d47a6;rules_cash_cont=b+0x380684;
    rules_ground_cont=b+0x22b652;rules_air_cont=b+0x22b0d1;rules_accuracy_cont=b+0x493c81;
    rules_ammo_original=b+0x463210;
    for(i=0;i<n;++i){
        const RULE_PATCH *p=&rule_patches[i];for(DWORD j=0;j<p->length;++j)bytes[j]=0x90;
        bytes[0]=p->opcode;wr32le(bytes+1,(DWORD)(ULONG_PTR)p->handler-(b+p->rva+5));
        if(!guide72_patch(b+p->rva,bytes,p->length)){
            while(i){p=&rule_patches[--i];guide72_patch(b+p->rva,(BYTE*)p->expect,p->length);}
            m109_atomic_line("HOST RULES installation failed");return;
        }
    }
    rules_ready=1;m109_atomic_line("HOST RULES private match settings ready");
}
