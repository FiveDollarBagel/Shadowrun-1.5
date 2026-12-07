/* M97: observe the actual 667520 call; never replace its selection decision.
   Included only in the selector97 profile, after the recovered declarations.
   Addresses are RVAs for the hash-identified Patch 3 executable. */
#define M97_MAX 256
typedef struct {
    DWORD address, active, key[4], state;
} M97_CANDIDATE;
typedef struct {
    DWORD seq, bank, key[4], selected, predicted, matches, join_b04, complete;
#ifdef SR_SELECTOR184
    DWORD steer_target, steer_hidden[2], steer_old[2], steer_count, steer_applied;
#endif
#if defined(SR_SELECTOR99) || defined(SR_SELECTOR100) || defined(SR_SELECTOR101) || defined(SR_SELECTOR101)
    DWORD patch_obj, patch_old, patch_new, patch_applied;
#endif
    M97_CANDIDATE candidates[18];
} M97_ROW;
static M97_ROW g_m97[M97_MAX];
static volatile DWORD g_m97_count;
static DWORD g_m97_target;
#if defined(SR_SELECTOR183) || defined(SR_SELECTOR184)
static volatile DWORD g_m183_budget;
static DWORD g_m183_last_key0=0xFFFFFFFFUL,g_m183_last_selected=0xFFFFFFFFUL,g_m183_last_matches=0xFFFFFFFFUL,g_m183_last_state=0xFFFFFFFFUL,g_m183_last_join=0xFFFFFFFFUL;
static volatile DWORD g_m184_remote_join_count;
static volatile DWORD g_m184_steer_budget;
#define M184_DEDI_XUID_MAX 16UL
static DWORD g_m184_dedi_xuids[M184_DEDI_XUID_MAX];
static DWORD g_m184_dedi_xuid_count;
static void m184_dedi_remote_reset(void){
    DWORD i;
    g_m184_remote_join_count=0;
    g_m184_steer_budget=0;
    g_m184_dedi_xuid_count=0;
    for(i=0;i<M184_DEDI_XUID_MAX;i++)g_m184_dedi_xuids[i]=0;
}
static DWORD m184_dedi_remote_note(DWORD xuid_lo){
    DWORD i;
    for(i=0;i<g_m184_dedi_xuid_count&&i<M184_DEDI_XUID_MAX;i++)if(g_m184_dedi_xuids[i]==xuid_lo)return 0;
    if(g_m184_dedi_xuid_count<M184_DEDI_XUID_MAX)g_m184_dedi_xuids[g_m184_dedi_xuid_count++]=xuid_lo;
    return 1;
}
static void m183_arm_join(DWORD xuid_lo,DWORD count_remote){
    char h[16];
    g_m183_budget=1024;
#ifdef SR_SELECTOR184
    if(count_remote){
        ++g_m184_remote_join_count;
        if(g_m184_remote_join_count>=2) g_m184_steer_budget=512;
    }
#endif
    g_m183_last_key0=g_m183_last_selected=g_m183_last_matches=g_m183_last_state=g_m183_last_join=0xFFFFFFFFUL;
    append_text("O183 SEL_ARM xuid_lo=");u32hex(h,xuid_lo);
#ifdef SR_SELECTOR184
    append_text(h); append_text(" remote_joins=");u32hex(h,g_m184_remote_join_count);append_text(h);
    append_text(" counted=");u32hex(h,count_remote);append_line(h);
#else
    append_line(h);
#endif
}
#endif
#ifdef SR_SELECTOR181
static volatile DWORD g_m181_dup_observations;
static volatile DWORD g_m181_learn_changes;
#endif

static M97_ROW *m97_before(BYTE *bank, BYTE *key) {
    DWORD ticket = 1, i, j;
    M97_ROW *row;
    /* Unique row reservation, including if calls arrive on multiple threads. */
    __asm__ volatile("lock; xaddl %0,%1" : "+r"(ticket), "+m"(g_m97_count) :: "memory", "cc");
#if defined(SR_SELECTOR183) || defined(SR_SELECTOR184)
    row = &g_m97[ticket % M97_MAX];
    mem_zero(row,sizeof(*row));
    row->seq = ticket;
#else
    if (ticket >= M97_MAX) return 0;
    row = &g_m97[ticket];
#endif
    row->bank = (DWORD)(ULONG_PTR)bank;
    for (j = 0; j < 4; ++j) row->key[j] = *(DWORD *)(key + 0x44 + j * 4);
    if (g_join_mgr) {
        BYTE *manager = (BYTE *)(ULONG_PTR)g_join_mgr;
        DWORD parent = *(DWORD *)(manager + 0xCA8);
        if (parent) row->join_b04 = *(DWORD *)((BYTE *)(ULONG_PTR)parent + 0xB04);
    }
    for (i = 0; i < 18; ++i) {
        BYTE *conduit = bank + 0x10 + i * 0x9800;
        M97_CANDIDATE *candidate = &row->candidates[i];
        candidate->address = (DWORD)(ULONG_PTR)conduit;
        candidate->active = *(BYTE *)(conduit + 0x97F8);
        if (!candidate->active) continue;
        candidate->state = *(DWORD *)(conduit + 0x170);
        for (j = 0; j < 4; ++j) candidate->key[j] = *(DWORD *)(conduit + 0x154 + j * 4);
        if (candidate->key[0] == row->key[0] && candidate->key[1] == row->key[1] &&
            candidate->key[2] == row->key[2] && candidate->key[3] == row->key[3]) {
            if (!row->matches) row->predicted = candidate->address;
            ++row->matches;
        }
    }
#ifdef SR_SELECTOR181
    /* Observation only.  Selector180 proved that duplicate exact conduits also
       occur during ordinary two-player joins, so 181 never edits selector keys.
       Record a small sample of duplicate states for later comparison. */
    if (row->matches >= 2) {
        DWORD waiting_count = 0, established_count = 0, obs;
        for (i = 0; i < 18; ++i) {
            M97_CANDIDATE *candidate = &row->candidates[i];
            if (!candidate->active) continue;
            if (candidate->key[0] != row->key[0] || candidate->key[1] != row->key[1] ||
                candidate->key[2] != row->key[2] || candidate->key[3] != row->key[3]) continue;
            if (candidate->state == 1) ++waiting_count;
            else if (candidate->state >= 2) ++established_count;
        }
        obs = ++g_m181_dup_observations;
        if (obs <= 12 || !(obs & 0x3FUL)) {
            char h[16];
            append_text("O181 DUP_OBS matches="); u32hex(h,row->matches); append_text(h);
            append_text(" waiting="); u32hex(h,waiting_count); append_text(h);
            append_text(" established="); u32hex(h,established_count); append_text(h);
            append_text(" join_b04="); u32hex(h,row->join_b04); append_line(h);
        }
    }
#endif
#if defined(SR_SELECTOR99) || defined(SR_SELECTOR100) || defined(SR_SELECTOR101) || defined(SR_SELECTOR101)
    /* 0.99/0.100 functional experiment: if the native selector has no exact match,
       but the current joining B04 is the unique active candidate whose
       IPv4/zero/port match exactly and only +154 differs, temporarily
       substitute packet K44 into +154. The original 667520 selector then
       runs unchanged. 0.99 restores +154 immediately; 0.100 keeps the learned
       remote-trunk value so outgoing serialization can address the same peer trunk. */
    if (!row->matches) {
        DWORD target = row->join_b04 ? row->join_b04 : g_m90_join_b04;
        M97_CANDIDATE *partial = 0;
        DWORD partials = 0;
        if (target) {
            for (i = 0; i < 18; ++i) {
                M97_CANDIDATE *candidate = &row->candidates[i];
                if (!candidate->active || candidate->address != target) continue;
                if (candidate->key[0] == row->key[0]) continue;
                if (candidate->key[1] != row->key[1] ||
                    candidate->key[2] != row->key[2] ||
                    candidate->key[3] != row->key[3]) continue;
                ++partials;
                partial = candidate;
            }
        }
        if (partials == 1 && partial) {
            BYTE *obj = (BYTE *)(ULONG_PTR)partial->address;
            row->patch_obj = partial->address;
            row->patch_old = *(DWORD *)(obj + 0x154);
            row->patch_new = row->key[0];
#ifdef SR_SELECTOR181
            {
                DWORD n = ++g_m181_learn_changes;
                if (n <= 16 || !(n & 0x3FUL)) {
                    char h[16];
                    append_text("O181 M101_LEARN obj="); u32hex(h,row->patch_obj); append_text(h);
                    append_text(" old="); u32hex(h,row->patch_old); append_text(h);
                    append_text(" new="); u32hex(h,row->patch_new); append_text(h);
                    append_text(" join_b04="); u32hex(h,row->join_b04); append_line(h);
                }
            }
#endif
            *(DWORD *)(obj + 0x154) = row->patch_new;
            __asm__ volatile("" ::: "memory");
            row->patch_applied = 1;
        }
    }
#endif

#ifdef SR_SELECTOR184
    /* 1.84 narrowly targets the topology observed only when the second remote
       player is introduced: exactly three conduits share the same selector key;
       JOIN_B04 is one of them, one other conduit is dormant (F170=0), and one
       other conduit is waiting (F170=1).  The waiting non-JOIN_B04 conduit is
       the player that later expires with status80=6 in selector183 traces.

       Never touch the ordinary two-player matches=2 path.  While the third
       conduit is still waiting, temporarily hide the other two exact matches
       from the native selector.  The original 667520 selector still runs and
       all routing words are restored immediately after it returns. */
    if (g_m184_remote_join_count >= 2 && g_m184_steer_budget &&
        row->matches == 3 && row->join_b04) {
        M97_CANDIDATE *target = 0;
        DWORD waiting_nonjoin = 0, dormant_nonjoin = 0, join_exact = 0;
        for (i = 0; i < 18; ++i) {
            M97_CANDIDATE *candidate = &row->candidates[i];
            if (!candidate->active) continue;
            if (candidate->key[0] != row->key[0] || candidate->key[1] != row->key[1] ||
                candidate->key[2] != row->key[2] || candidate->key[3] != row->key[3]) continue;
            if (candidate->address == row->join_b04) { ++join_exact; continue; }
            if (candidate->state == 1) { ++waiting_nonjoin; target = candidate; }
            else if (candidate->state == 0) ++dormant_nonjoin;
        }
        if (join_exact == 1 && waiting_nonjoin == 1 && dormant_nonjoin == 1 && target) {
            DWORD hidden = 0;
            row->steer_target = target->address;
            for (i = 0; i < 18 && hidden < 2; ++i) {
                M97_CANDIDATE *candidate = &row->candidates[i];
                BYTE *obj;
                if (!candidate->active || candidate->address == target->address) continue;
                if (candidate->key[0] != row->key[0] || candidate->key[1] != row->key[1] ||
                    candidate->key[2] != row->key[2] || candidate->key[3] != row->key[3]) continue;
                obj = (BYTE *)(ULONG_PTR)candidate->address;
                row->steer_hidden[hidden] = candidate->address;
                row->steer_old[hidden] = *(DWORD *)(obj + 0x154);
                *(DWORD *)(obj + 0x154) = row->key[0] ^ 0xA5A5A5A5UL;
                ++hidden;
            }
            if (hidden == 2) {
                __asm__ volatile("" ::: "memory");
                row->steer_count = hidden;
                row->steer_applied = 1;
                --g_m184_steer_budget;
            } else {
                DWORD k;
                for (k = 0; k < hidden; ++k) {
                    BYTE *obj = (BYTE *)(ULONG_PTR)row->steer_hidden[k];
                    *(DWORD *)(obj + 0x154) = row->steer_old[k];
                }
                row->steer_count = 0;
            }
        }
    }
#endif
    return row;
}
static void m97_after(M97_ROW *row, DWORD selected) {
    if (row) {
        row->selected = selected;
#ifdef SR_SELECTOR184
        if (row->steer_applied) {
            DWORD k; char h[16];
            __asm__ volatile("" ::: "memory");
            for (k = 0; k < row->steer_count && k < 2; ++k) {
                BYTE *obj = (BYTE *)(ULONG_PTR)row->steer_hidden[k];
                *(DWORD *)(obj + 0x154) = row->steer_old[k];
            }
            __asm__ volatile("" ::: "memory");
            append_text("O184 THIRD_STEER seq=");u32hex(h,row->seq);append_text(h);
            append_text(" target=");u32hex(h,row->steer_target);append_text(h);
            append_text(" selected=");u32hex(h,selected);append_text(h);
            append_text(" hidden=");u32hex(h,row->steer_count);append_text(h);
            append_text(" budget=");u32hex(h,g_m184_steer_budget);append_line(h);
        }
#endif
#if defined(SR_SELECTOR183) || defined(SR_SELECTOR184)
        if(g_m183_budget){
            DWORD i,sel_state=0xFFFFFFFFUL;
            for(i=0;i<18;i++) if(row->candidates[i].active && row->candidates[i].address==selected){sel_state=row->candidates[i].state;break;}
            if(row->key[0]!=g_m183_last_key0 || selected!=g_m183_last_selected || row->matches!=g_m183_last_matches || sel_state!=g_m183_last_state || row->join_b04!=g_m183_last_join){
                char h[16];
                append_text("O183 SEL seq=");u32hex(h,row->seq);append_text(h);
                append_text(" key0=");u32hex(h,row->key[0]);append_text(h);
                append_text(" selected=");u32hex(h,selected);append_text(h);
                append_text(" state=");u32hex(h,sel_state);append_text(h);
                append_text(" matches=");u32hex(h,row->matches);append_text(h);
                append_text(" join_b04=");u32hex(h,row->join_b04);append_line(h);
                g_m183_last_key0=row->key[0];g_m183_last_selected=selected;g_m183_last_matches=row->matches;g_m183_last_state=sel_state;g_m183_last_join=row->join_b04;
            }
            --g_m183_budget;
        }
#endif
#ifdef SR_SELECTOR99
        if (row->patch_applied && row->patch_obj) {
            BYTE *obj = (BYTE *)(ULONG_PTR)row->patch_obj;
            __asm__ volatile("" ::: "memory");
            *(DWORD *)(obj + 0x154) = row->patch_old;
            __asm__ volatile("" ::: "memory");
        }
#endif
        __asm__ volatile("" ::: "memory");
        row->complete = 1;
    }
}
__declspec(naked) static void m97_wrap(void) { __asm {
    /* Entry: [esp]=return, [esp+4]=key, ecx=bank (thiscall).
       Reserve one stack-local pointer; do not use a shared current-row slot. */
    sub esp,4
    pushfd
    pushad
    mov eax,dword ptr [esp+2Ch]
    push eax
    push ecx
    call m97_before
    add esp,8
    mov dword ptr [esp+24h],eax
    popad
    popfd
    push dword ptr [esp+8]
    call dword ptr [g_m97_target]
    /* Original callee removed the duplicated argument. Preserve its complete
       register/flag result around the after-capture, including EAX. */
    pushfd
    pushad
    push eax
    push dword ptr [esp+28h]
    call m97_after
    add esp,8
    popad
    popfd
    lea esp,[esp+4]
    ret 4
}}
static void install_m97_once(void) {
    BYTE *exe = (BYTE *)find_module("Shadowrun.exe"), *site;
    DWORD old, ignored, i;
    static DWORD attempted;
    static const BYTE call_bytes[5] = {0xE8,0x1E,0xFE,0xFF,0xFF};
    static const BYTE selector_head[10] = {0x8B,0x54,0x24,0x04,0x56,0x33,0xC0,0x33,0xF6,0x57};
    typedef BOOL (STDCALL *FLUSH)(HANDLE,const void *,UINT);
    FLUSH flush;
    if (attempted) return;
    attempted = 1;
    if (!exe) { append_line("M97 executable missing; not installed"); return; }
    site = exe + 0x2676FD;
    for (i=0;i<5;++i) if (site[i]!=call_bytes[i]) { append_line("M97 call signature mismatch; not installed"); return; }
    for (i=0;i<10;++i) if (exe[0x267520+i]!=selector_head[i]) { append_line("M97 selector signature mismatch; not installed"); return; }
    flush = (FLUSH)pGetProcAddress(find_module("kernel32.dll"),"FlushInstructionCache");
    if (!flush) { append_line("M97 cache flush unavailable; not installed"); return; }
    g_m97_target = (DWORD)(ULONG_PTR)(exe+0x267520);
    if (!pVirtualProtect(site,5,0x40,&old)) { append_line("M97 protect failed; not installed"); return; }
    /* Keep the E8 opcode and replace only its relative destination. Installed
       during XNetStartup, as are the baseline's other diagnostic probes. */
    *(DWORD *)(site+1) = (DWORD)(ULONG_PTR)m97_wrap-(DWORD)(ULONG_PTR)(site+5);
    pVirtualProtect(site,5,old,&ignored);
    flush((HANDLE)(ULONG_PTR)0xFFFFFFFFUL,site,5);
#ifdef SR_SELECTOR101
    append_line("M181 native selector preserved; M101 learner diagnostics installed 6676FD");
#elif defined(SR_SELECTOR100)
    append_line("M100 persistent JOIN_B04 remote-trunk learner installed 6676FD; native selector unchanged");
#elif defined(SR_SELECTOR99)
    append_line("M99 guarded native-selector fallback installed 6676FD; temporary JOIN_B04 R154 substitution only");
#else
    append_line("M97 actual selector call tracer installed 6676FD; observation only");
#endif
}
static void m97_field(const char *label, DWORD value) {
    char hex[16]; append_text(label); u32hex(hex,value); append_text(hex);
}
static void m97_dump(void) {
    DWORD i,j,n=g_m97_count,start=0;
    if (n>M97_MAX) { start=n-M97_MAX; n=M97_MAX; }
    append_line("=== SELECTOR_097_BEGIN ===");
    m97_field("M97 calls=",g_m97_count); append_line("");
    for(i=0;i<n;++i) {
#if defined(SR_SELECTOR183) || defined(SR_SELECTOR184)
        DWORD seq=start+i; M97_ROW *r=&g_m97[seq % M97_MAX]; if(!r->complete || r->seq!=seq) continue;
        m97_field("M97 seq=",seq);
#else
        M97_ROW *r=&g_m97[i]; if(!r->complete) continue;
        m97_field("M97 row=",i);
#endif
        m97_field(" bank=",r->bank);
        m97_field(" K44=",r->key[0]);m97_field(" K48=",r->key[1]);
        m97_field(" K4C=",r->key[2]);m97_field(" K50=",r->key[3]);
        m97_field(" selected=",r->selected);m97_field(" predicted=",r->predicted);
        m97_field(" matches=",r->matches);m97_field(" join_b04=",r->join_b04);append_line("");
#if defined(SR_SELECTOR99) || defined(SR_SELECTOR100) || defined(SR_SELECTOR101) || defined(SR_SELECTOR101)
        if (r->patch_applied) {
#ifdef SR_SELECTOR101
            m97_field("M101LEARN row=",i);
#elif defined(SR_SELECTOR100)
            m97_field("M100LEARN row=",i);
#else
            m97_field("M99FIX row=",i);
#endif
            m97_field(" obj=",r->patch_obj);
            m97_field(" oldR154=",r->patch_old);m97_field(" tempR154=",r->patch_new);
            m97_field(" selected=",r->selected);append_line("");
        }
#endif
        for(j=0;j<18;++j) {
            M97_CANDIDATE *c=&r->candidates[j];if(!c->active)continue;
            m97_field("M97C row=",i);m97_field(" slot=",j);m97_field(" obj=",c->address);
            m97_field(" active=",c->active);m97_field(" F170=",c->state);
            m97_field(" R154=",c->key[0]);m97_field(" R158=",c->key[1]);
            m97_field(" R15C=",c->key[2]);m97_field(" R160=",c->key[3]);append_line("");
        }
    }
    append_line("=== SELECTOR_097_END ===");
}
