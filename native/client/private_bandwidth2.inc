/* Private-host adaptive startup and graduated roster growth. Native code owns
   the rate ramp, per-peer cap, congestion counters and history records. */
static DWORD g_pbw2_enabled, g_pbw2_original;
static DWORD g_pbw2_epoch, g_pbw2_epoch_counter, g_pbw2_seeded_epoch;
static DWORD g_pbw2_trial_epoch, g_pbw2_trial_target;
static DWORD g_pbw2_trials, g_pbw2_publications;
static void pbw2_window(char **text) {
    if (!g_pbw2_enabled) return;
    cj1_field(text, " adaptive_trials=", __atomic_load_n(&g_pbw2_trials, __ATOMIC_RELAXED));
    cj1_field(text, " adaptive_pubs=", __atomic_load_n(&g_pbw2_publications, __ATOMIC_RELAXED));
}

static DWORD pbw2_load(DWORD *value) {
    return __atomic_load_n(value, __ATOMIC_ACQUIRE);
}
static void pbw2_store(DWORD *value, DWORD n) {
    __atomic_store_n(value, n, __ATOMIC_RELEASE);
}
/* Called under the existing host session lock only on an identity change. */
static void pbw2_session_start(void) {
    if (++g_pbw2_epoch_counter == 0) ++g_pbw2_epoch_counter;
    pbw2_store(&g_pbw2_epoch, g_pbw2_epoch_counter);
}
static int pbw2_large_host(const PBW1_STATE *s) {
    return g_online_host_active && !g_dedicated_advert_active && !s->dedicated &&
        s->phase == 7 && s->match_type == 1 && s->authority == 1 &&
        s->configuration == 2 && s->native_enabled == 1 && !s->override_mode &&
        s->learning == 1 && s->frequency == 30 && s->host == s->local &&
        s->local_flag == 1 && s->host_flag == 1 && s->connected >= 6 &&
        s->connected <= 16 && s->connected == s->native_count &&
        s->connected == pbw1_popcount(s->mask) && s->local_index < 32 &&
        (s->mask & (1UL << s->local_index));
}
/* A history entry is 16 bytes. Its last four bytes start with the result
   flag. The game's table holds at most 200 entries. A sampled failure keeps
   native learning in control. This scan runs only when starting a trial. */
static int pbw2_clean_history(DWORD history, DWORD count) {
    DWORD i;
    if (count > 200 || !pbw1_readable(history, 16 + 16 * count)) return 0;
    for (i = 0; i < count; ++i)
        if (pbw1_byte(history + 28 + 16 * i) != 1) return 0;
    return pbw1_word(history + 12) == count;
}
static DWORD CDECL pbw2_choose(DWORD owner, DWORD original, DWORD native_cap) {
    PBW1_STATE state;
    DWORD history, count, estimate, requested, target, prior_trial;
    DWORD epoch = pbw2_load(&g_pbw2_epoch);
    pbw2_store(&g_pbw2_trial_epoch, 0);
    if (!g_pbw2_enabled || !epoch || !original || native_cap <= original ||
        !pbw1_snapshot(owner, &state) || !pbw2_large_host(&state) ||
        state.period_lo || state.period_hi != 0x80000000UL ||
        state.allocator < 3 || state.allocator > 5) return original;
    requested = pbw1_word(owner + 0xedc);
    if (requested != original || pbw1_word(owner + 0xe9c)) return original;
    history = g_fov_base + 0x113e260;
    if (!pbw1_readable(history, 16) || pbw1_byte(history) != 1) return original;
    count = pbw1_word(history + 12);
    estimate = pbw1_word(history + 4);
    prior_trial = pbw2_load(&g_pbw2_seeded_epoch);
    if (!count) {
        if (prior_trial == epoch || original != 128000 || estimate != original) return original;
    } else {
        if (state.allocator != 3 || original <= estimate || original - estimate != 16000 || !estimate ||
            state.working < estimate || !pbw2_clean_history(history, count)) return original;
    }
    target = (state.connected - 1) * 65536UL;
    /* Grow an established healthy link by at most one doubling per successful
       native learning period. A failed trial stays in the original policy. */
    if (count && estimate < target / 2) target = estimate * 2;
    if (target > native_cap) target = native_cap;
    if (target <= original || pbw2_load(&g_pbw2_epoch) != epoch) return original;
    /* The game later records owner+EDC as the attempted target, whether
       this trial succeeds or fails. Only change it at native trial entry. */
    *(volatile DWORD *)(ULONG_PTR)(owner + 0xedc) = target;
    pbw2_store(&g_pbw2_seeded_epoch, epoch);
    pbw2_store(&g_pbw2_trial_target, target);
    pbw2_store(&g_pbw2_trial_epoch, epoch);
    __atomic_fetch_add(&g_pbw2_trials, 1, __ATOMIC_RELAXED);
    return target;
}
/* Limit provisional publication to the native allowance actually reached.
   After a trial ends the existing history publisher resumes automatically. */
static DWORD pbw2_publication(DWORD descriptor, DWORD history) {
    PBW1_STATE s;
    DWORD epoch = pbw2_load(&g_pbw2_trial_epoch), target, active;
    if (!epoch || epoch != pbw2_load(&g_pbw2_epoch) || !g_pbw2_enabled ||
        history != g_fov_base + 0x113e260 || !pbw1_readable(history, 16) ||
        pbw1_byte(history) != 1 || !pbw1_snapshot(g_fov_base + 0x153e520, &s) ||
        !pbw2_large_host(&s) || descriptor != s.local || s.allocator > 3 ||
        (!s.period_lo && s.period_hi == 0x80000000UL)) return 0;
    target = pbw2_load(&g_pbw2_trial_target);
    if (s.working != target || pbw1_word(s.owner + 0xedc) != target) return 0;
    active = s.saved < target ? s.saved : target;
    if (!active || epoch != pbw2_load(&g_pbw2_epoch) ||
        epoch != pbw2_load(&g_pbw2_trial_epoch)) return 0;
    __atomic_fetch_add(&g_pbw2_publications, 1, __ATOMIC_RELAXED);
    return active;
}
__declspec(naked) static void pbw2_start_wrap(void) { __asm {
    pushfd
    pushad
    mov ebx,esp
    sub esp,220h
    and esp,0fffffff0h
    fxsave [esp]
    mov eax,fs:[34h]
    mov [esp+200h],eax
    mov dword ptr [esp+204h],1f80h
    ldmxcsr [esp+204h]
    fninit
    cld
    push dword ptr [ebx+1ch]
    push dword ptr [ebx+28h]
    push dword ptr [ebx+18h]
    call pbw2_choose
    add esp,12
    mov [ebx+28h],eax
    mov eax,[esp+200h]
    mov fs:[34h],eax
    fxrstor [esp]
    mov esp,ebx
    popad
    popfd
    jmp dword ptr [g_pbw2_original]
}}
static void pbw2_install(void) {
    /* Check operand setup and the original destination as one signature. */
    static const BYTE original[] = {
        0x8b,0xbe,0xdc,0x0e,0,0,0x8b,0xce,0xe8,0x47,0xf9,0xff,0xff,
        0x3b,0xc3,0x0f,0x86,0xc0,0,0,0,0x3b,0xf8,0x0f,0x47,0xf8,
        0x57,0x8b,0xce,0xe8,0x42,0xcd,0xff,0xff
    };
    DWORD base = g_fov_base, site = base + 0x24fc59, old = 0, touched = 0;
    BYTE change[5] = {0xe8,0,0,0,0};
    if (g_pbw2_enabled) return;
    if (!g_pbw1_enabled || !guide72_signature(base+0x24fc3c,original,sizeof(original))) goto failed;
    g_pbw2_original = base + 0x24c9a0;
    *(DWORD *)(change+1) = (DWORD)(ULONG_PTR)pbw2_start_wrap - (site + 5);
    if (!pbw1_write(site,change,&old,&touched)) {
        if (touched) pbw1_restore(site,original+29,old);
        goto failed;
    }
    pbw2_store(&g_pbw2_enabled, 1);
    m109_atomic_line("PBW2 READY private adaptive bandwidth");
    return;
failed:
    m109_atomic_line("PBW2 DISABLED private adaptive bandwidth");
}
