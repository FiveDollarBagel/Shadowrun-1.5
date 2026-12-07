/* The shared round reader deserializes seven doubles starting at mode+0x70.
 * +0x90 is regulation, +0x98 sudden death. Change regulation only for the
 * three retail multiplayer modes. Older .07 archives also work. */
static DWORD round_clock_base,round_load_cont,round_read_cont;
static const DWORD round_seconds_high[] = {0x0,0x404e0000,0x405e0000,0x40668000,0x406e0000,0x4072c000,0x40768000,0x407a4000,0x407e0000,0x4080e000,0x4082c000,0x4084a000,0x40868000,0x40886000,0x408a4000,0x408c2000,0x408e0000,0x408fe000,0x4090e000,0x4091d000,0x4092c000,0x4093b000,0x4094a000,0x40959000,0x40968000,0x40977000,0x40986000,0x40995000,0x409a4000,0x409b3000,0x409c2000,0x409d1000,0x409e0000,0x409ef000,0x409fe000,0x40a06800,0x40a0e000,0x40a15800,0x40a1d000,0x40a24800,0x40a2c000,0x40a33800,0x40a3b000,0x40a42800,0x40a4a000,0x40a51800,0x40a59000,0x40a60800,0x40a68000,0x40a6f800,0x40a77000,0x40a7e800,0x40a86000,0x40a8d800,0x40a95000,0x40a9c800,0x40aa4000,0x40aab800,0x40ab3000,0x40aba800,0x40ac2000};
#ifdef PRIVATE_ROUND_SETTINGS
/* An admitted guest already has the host snapshot before the gateway launches
 * retail. The lobby widget's ready flags can drop while the same party plays.
 * Bind the clock to that party until teardown, and reject a different room. */
static DWORD round_private_minutes(DWORD mode){
    DWORD b=g_fov_base,room=b+0x153e520;
    if(!b||g_dedicated_advert_active||g_remote_dedicated_active||
       pbw1_byte(b+0x1542c0c)||pbw1_byte(mode+0x68))return 4;
    if(g_online_host_active){
        if(g_host_sid_valid&&(__atomic_load_n(&rules_owner_bits,__ATOMIC_ACQUIRE)&(1UL<<17)))
            return __atomic_load_n(&rules_host.value[RULE_TIMER],__ATOMIC_ACQUIRE);
        return 4;
    }
    DWORD generation=__atomic_load_n(&rules_poll_active,__ATOMIC_ACQUIRE);
    if(!generation)return 4;
    if(!rules_guest_room(0)){
        if(__atomic_load_n(&rules_timer_session,__ATOMIC_ACQUIRE)!=generation||
           pbw1_word(room)!=b+0xb3b784||pbw1_byte(room+0xaf8))return 4;
        DWORD lo=rd32le((const BYTE*)(room+0xade)),hi=rd32le((const BYTE*)(room+0xae2));
        if((lo|hi)&&(lo!=__atomic_load_n(&rules_guest_sid[0],__ATOMIC_RELAXED)||
                    hi!=__atomic_load_n(&rules_guest_sid[1],__ATOMIC_RELAXED)))return 4;
    }
    DWORD bits=__atomic_load_n(&rules_guest_bits,__ATOMIC_ACQUIRE);
    DWORD minutes=__atomic_load_n(&rules_client.value[RULE_TIMER],__ATOMIC_ACQUIRE);
    if(__atomic_load_n(&rules_poll_active,__ATOMIC_ACQUIRE)!=generation||!(bits&(1UL<<17)))return 4;
    return minutes;
}
#endif
static __attribute__((target("no-sse,no-sse2,no-mmx"))) void STDCALL round_clock_set(DWORD mode){
    DWORD b=round_clock_base,vt=*(DWORD*)mode-b;
    if(vt!=0xb486b4&&vt!=0xb489a4&&vt!=0xb48c84)return;
    DWORD minutes=4;
#ifdef PRIVATE_ROUND_SETTINGS
    minutes=round_private_minutes(mode);
    if(minutes<1||minutes>60)minutes=4;
#endif
    DWORD *value=(DWORD*)(mode+0x90);
    if(value[0]||value[1]!=round_seconds_high[minutes]){
        value[0]=0;value[1]=round_seconds_high[minutes];
    }
}
__declspec(naked) static void round_clock_load(void){__asm{
    pushfd
    pushad
    push edi
    call round_clock_set
    popad
    popfd
    mov eax,[esi]
    mov edx,[eax+18h]
    jmp dword ptr [round_load_cont]
}}
__declspec(naked) static void round_clock_read(void){__asm{
    pushfd
    pushad
    push esi
    call round_clock_set
    popad
    popfd
    fsubr qword ptr [esi+90h]
    jmp dword ptr [round_read_cont]
}}
/* Only the HUD formats this value into signed minutes and seconds. Keep the
 * simulation's signed result for expiry, scoring, and Raid sudden death. */
static DWORD round_hud_cont,round_score_cont;
__declspec(naked) static void round_clock_hud(void){__asm{
    xorpd xmm0,xmm0
    maxsd xmm0,qword ptr [esp+2ch]
    jmp dword ptr [round_hud_cont]
}}
/* The scoreboard has its own float copy of the regulation clock. Other
 * scoreboard phases have separate display semantics. */
__declspec(naked) static void round_clock_score(void){__asm{
    movss xmm0,dword ptr [esp+18h]
    pushfd
    cmp dword ptr [ebp+0a8h],3
    jne score_done
    xorps xmm0,xmm0
    maxss xmm0,dword ptr [esp+1ch]
score_done:
    popfd
    jmp dword ptr [round_score_cont]
}}
static void round_clock_install(DWORD b){
    static const BYTE load[]={0x8b,0x06,0x8b,0x50,0x18};
    static const BYTE read[]={0xdc,0xae,0x90,0,0,0};
    static const BYTE hud[]={0xf2,0x0f,0x10,0x44,0x24,0x2c};
    static const BYTE score[]={0xf3,0x0f,0x10,0x44,0x24,0x18};
    BYTE op[6]={0xe9,0,0,0,0,0x90};
    if(round_clock_base||!b||!pVirtualProtect||!g_guide72_flush||!guide72_signature(b+0x11e574,load,5)||!guide72_signature(b+0x11db0b,read,6)||!guide72_signature(b+0x5044f1,hud,6)||!guide72_signature(b+0x35fbd8,score,6))return;
    round_clock_base=b;round_load_cont=b+0x11e579;round_read_cont=b+0x11db11;round_hud_cont=b+0x5044f7;round_score_cont=b+0x35fbde;
    wr32le(op+1,(DWORD)round_clock_load-(b+0x11e579));
    if(!guide72_patch(b+0x11e574,op,5)){round_clock_base=0;return;}
    wr32le(op+1,(DWORD)round_clock_read-(b+0x11db10));
    if(!guide72_patch(b+0x11db0b,op,6)){guide72_patch(b+0x11e574,(BYTE*)load,5);round_clock_base=0;return;}
    wr32le(op+1,(DWORD)round_clock_hud-(b+0x5044f6));
    if(!guide72_patch(b+0x5044f1,op,6)){
        guide72_patch(b+0x11db0b,(BYTE*)read,6);
        guide72_patch(b+0x11e574,(BYTE*)load,5);round_clock_base=0;return;
    }
    wr32le(op+1,(DWORD)round_clock_score-(b+0x35fbdd));
    if(!guide72_patch(b+0x35fbd8,op,6)){
        guide72_patch(b+0x5044f1,(BYTE*)hud,6);
        guide72_patch(b+0x11db0b,(BYTE*)read,6);
        guide72_patch(b+0x11e574,(BYTE*)load,5);round_clock_base=0;
    }
}
