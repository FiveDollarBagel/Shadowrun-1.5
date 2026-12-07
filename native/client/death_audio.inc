/* Watch the camera's life requests at the existing game audio wrapper.
 * The native audio queue owns its bank data. Never read the audio worker's tables. */
typedef DWORD (CDECL *GA1_SET_STATE)(const WORD *, const WORD *);
static GA1_SET_STATE ga1_native;
typedef DWORD (__thiscall *GA3_APPLY_STATE)(void *, DWORD, DWORD, DWORD);
static GA3_APPLY_STATE ga3_native_apply;
enum { GA3_BANK_NONE, GA3_BANK_DEAD, GA3_BANK_ALIVE };
static volatile DWORD ga3_bank_event, ga3_bank_due;

/* The authored Smoke events change the same Wwise life group as the camera.
 * Only publish the last relevant bank action. Audio never takes the game lock
 * or reads a pawn. Forward every action, with its original transition flag. */
static DWORD __thiscall ga3_bank_apply(void *manager, DWORD group, DWORD state, DWORD transition) {
    DWORD result = ga3_native_apply(manager, group, state, transition);
    if (group == 0x36d && (state == 0x370 || state == 0x36f))
        __atomic_store_n(&ga3_bank_event, state == 0x370 ? GA3_BANK_DEAD : GA3_BANK_ALIVE, __ATOMIC_RELEASE);
    return result;
}
typedef void (STDCALL *GA1_LOCK_FN)(void *);
typedef BYTE (STDCALL *GA1_TRY_LOCK_FN)(void *);
static GA1_LOCK_FN ga1_enter, ga1_leave;
static GA1_TRY_LOCK_FN ga1_try_enter;
/* An SRWLOCK is one zero-initialized pointer. This DLL is x86. */
static void *ga1_lock;
static volatile DWORD ga1_pending;
static volatile DWORD ga1_last_check;
static DWORD ga1_human_id, ga1_body_id, ga1_stable_since, ga1_attempts, ga2_last_attempt;
/* On the game thread, remember one actual death of the primary player's owned
 * pawn. Only the matching native resurrection target can authorize the
 * settled death overlay exception. All fields are protected by ga1_lock. */
typedef DWORD (__thiscall *GA4_RESOLVE)(const void *);
static GA4_RESOLVE ga4_resolve;
static struct {
    DWORD human, body, camera, overlay, last_dead, target, notified_at;
    int notified, seen_alive;
} ga4_revive;

static void ga4_clear(void) { mem_zero(&ga4_revive,sizeof(ga4_revive)); }

static int ga2_smoke_clear(DWORD pawn);

static void ga4_note_death(DWORD human, DWORD body, DWORD camera, DWORD now) {
    ga4_revive.human=human;
    ga4_revive.body=body;
    ga4_revive.camera=kbm1_u32(camera+4);
    ga4_revive.overlay=kbm1_u32(camera+0x45c);
    ga4_revive.last_dead=now;
}

static int ga4_death_overlay(DWORD camera) {
    return kbm1_u32(camera+0x468)==0x3f800000 && !kbm1_u32(camera+0x46c);
}

/* Dead players can stop receiving input callbacks. At an accepted target
 * notification the former pawn may still be owned and natively dead. */
static void ga4_note_at_target(DWORD pawn, DWORD now) {
    DWORD owner=kbm1_u32(pawn+0xf90), human=kbm1_resolve(owner,0x694);
    DWORD app, camera, body, old, model;
    if (!human || !kbm1_is_human(human) || kbm1_u32(human+0x100) ||
        !*(BYTE *)(ULONG_PTR)(human+0x104) || *(BYTE *)(ULONG_PTR)(human+0x21a) ||
        *(BYTE *)(ULONG_PTR)(human+0x220)) return;
    body=kbm1_u32(human+0x11c);
    old=kbm1_resolve(body,0xf98);
    if (!old || kbm1_u32(old+0xf90)!=owner || !ga2_smoke_clear(old)) return;
    model=kbm1_resolve(kbm1_u32(old+0x1c),0xa8);
    if (!model || !*(BYTE *)(ULONG_PTR)(model+0x8d) ||
        !((KBM2_THIS0)(ULONG_PTR)(g_kbm1_base+0x37e2a0))((void *)(ULONG_PTR)human)) return;
    app=kbm1_u32(g_kbm1_base+0xe77b7c);
    if (!guide72_range(app,0x50,0)) return;
    camera=kbm1_resolve(kbm1_u32(app+0x40),0x470);
    if (camera && kbm1_u32(camera)==g_kbm1_base+0xb46e44 && ga4_death_overlay(camera))
        ga4_note_death(owner,body,camera,now);
}

static DWORD __thiscall ga4_resurrection_target(const void *caster_ref) {
    DWORD result = ga4_resolve(caster_ref);
    DWORD pawn = (DWORD)(ULONG_PTR)caster_ref - 0x314;
    DWORD human, body, target, now;
    ga1_enter(&ga1_lock);
    if ((ga1_pending || ga3_bank_due ||
        __atomic_load_n(&ga3_bank_event,__ATOMIC_ACQUIRE)==GA3_BANK_DEAD) &&
        !ga4_revive.notified && guide72_range(pawn,0xf98,0)) {
        now=pGetTickCount();
        if (!ga4_revive.body || now-ga4_revive.last_dead > 5000)
            ga4_note_at_target(pawn,now);
        target=kbm1_u32(pawn+4);
        human=kbm1_resolve(ga4_revive.human,0x694);
        if (ga4_revive.body && human && kbm1_is_human(human) && now-ga4_revive.last_dead <= 5000 &&
            !kbm1_u32(human+0x100) && !*(BYTE *)(ULONG_PTR)(human+0x220) &&
            kbm1_resolve(target,0xf98)==pawn && kbm1_u32(pawn+0xf90)==ga4_revive.human) {
            body=kbm1_u32(human+0x11c);
            if (body==ga4_revive.body || body==target) {
                ga4_revive.target=target;
                ga4_revive.notified=1;
                ga4_revive.notified_at=now;
            }
        }
    }
    ga1_leave(&ga1_lock);
    return result;
}

static const WORD *ga1_name(DWORD rva) { return (const WORD *)(ULONG_PTR)(g_kbm1_base+rva); }

static void ga1_clear_observation(void) {
    ga1_human_id = ga1_body_id = ga1_stable_since = ga1_attempts = ga2_last_attempt = 0;
}

/* Serialize the queue submission and its outcome so an older correction cannot
 * overtake a newer death request. Other audio groups always take their original path. */
static DWORD CDECL ga1_state(const WORD *group, const WORD *value) {
    DWORD result;
    if (group != ga1_name(0xb46e24) ||
        (value != ga1_name(0xb46e30) && value != ga1_name(0xb2d544)))
        return ga1_native(group,value);
    ga1_enter(&ga1_lock);
    result = ga1_native(group,value);
    ga4_clear();
    ga1_clear_observation();
    /* A Smoke bank action can set the same mix directly on the audio thread,
     * after the camera has already submitted alive. Keep one confirmation
     * due across that handoff. An ordinary alive with no preceding death
     * or rejection does not arm the check. */
    if ((value == ga1_name(0xb46e30) && result == 1) ||
        (value == ga1_name(0xb2d544) && result != 1))
        __atomic_store_n(&ga1_pending,1,__ATOMIC_RELEASE);
    ga1_leave(&ga1_lock);
    return result;
}

/* The Ghost (Smoke) update writes its blend to pawn+984, and its
 * teardown writes zero. Preserve a legitimate Smoke mix during either fade. */
static int ga2_smoke_clear(DWORD pawn) {
    return (kbm1_u32(pawn+0x984) & 0x7fffffffUL) == 0;
}

static int ga2_secondary_clear(DWORD slot) {
    typedef DWORD (__thiscall *LOCAL_HUMAN)(void *, DWORD);
    DWORD profile = kbm1_u32(g_kbm1_base+0x113cdc0+4*slot);
    DWORD players = kbm1_u32(g_kbm1_base+0xe79074), human, pawn;
    if (!guide72_range(profile,0x54,0) || !guide72_range(players,0xa0,0)) return 0;
    human = ((LOCAL_HUMAN)(ULONG_PTR)(g_kbm1_base+0xec4e0))((void *)(ULONG_PTR)players,profile+8);
    if (!kbm1_is_human(human) || kbm1_u32(human+0x100)!=slot ||
        !*(BYTE *)(ULONG_PTR)(human+0x104) || *(BYTE *)(ULONG_PTR)(human+0x21a) ||
        *(BYTE *)(ULONG_PTR)(human+0x220)) return 0;
    pawn = kbm1_resolve(kbm1_u32(human+0x11c),0xf98);
    return pawn && kbm1_u32(pawn+0xf90)==kbm1_u32(human+4) && ga2_smoke_clear(pawn);
}

static int ga1_living_body(DWORD human, DWORD now, DWORD *body_id) {
    DWORD app, view, pawn, camera, id, body, camera_index, other, model;
    int revive_overlay=0;
    if (!kbm1_is_human(human)) return 0;
    id = kbm1_u32(human+4);
    if (kbm1_resolve(id,0x694) != human ||
        !*(BYTE *)(ULONG_PTR)(human+0x104) || *(BYTE *)(ULONG_PTR)(human+0x21a) ||
        *(BYTE *)(ULONG_PTR)(human+0x220) || kbm1_u32(human+0x100) != 0) return 0;
    body = kbm1_u32(human+0x11c);
    pawn = kbm1_resolve(body,0xf98);
    if (!pawn || !ga2_smoke_clear(pawn) || kbm1_u32(pawn+4) != body || kbm1_u32(pawn+0xf90) != id) return 0;
    model = kbm1_resolve(kbm1_u32(pawn+0x1c),0xa8);
    if (!model || !*(BYTE *)(ULONG_PTR)(model+0x8d)) return 0;
    app = kbm1_u32(g_kbm1_base+0xe77b7c);
    if (!guide72_range(app,0x50,0)) return 0;
    camera = kbm1_resolve(kbm1_u32(app+0x40),0x470);
    if (!camera || kbm1_u32(camera) != g_kbm1_base+0xb46e44) return 0;
    if (ga4_revive.body && (ga4_revive.human != id ||
        (body!=ga4_revive.body && ga4_revive.notified && body!=ga4_revive.target) ||
        (!ga4_revive.notified && body!=ga4_revive.body && now-ga4_revive.last_dead > 5000) ||
        ga4_revive.camera != kbm1_u32(camera+4) ||
        (ga4_revive.notified && now-ga4_revive.notified_at > (ga4_revive.seen_alive ? 15000U : 5000U)))) ga4_clear();
    if (((KBM2_THIS0)(ULONG_PTR)(g_kbm1_base+0x37e2a0))((void *)(ULONG_PTR)human)) {
        if (ga4_revive.seen_alive) ga4_clear();
        if (ga4_revive.body==body) ga4_revive.last_dead=now;
        if (ga4_resolve && !ga4_revive.body && (ga1_pending || ga3_bank_due) &&
            ga4_death_overlay(camera)) ga4_note_death(id,body,camera,now);
        return 0;
    }
    if (ga4_revive.notified && body==ga4_revive.target) ga4_revive.seen_alive=1;
    view = kbm1_resolve(kbm1_u32(human+0x690),0x464);
    if (!view || !*(BYTE *)(ULONG_PTR)(view+0x14) || kbm1_u32(view+0x460) != id) return 0;
    /* The life group is global. Respect the other cameras in a local game. */
    for (camera_index=0; camera_index<4; ++camera_index) {
        other = kbm1_resolve(kbm1_u32(app+0x40+4*camera_index),0x470);
        if (!other) continue;
        if (camera_index && revive_overlay) return 0;
        if (kbm1_u32(other) != g_kbm1_base+0xb46e44 ||
            (camera_index && !ga2_secondary_clear(camera_index))) return 0;
        if (!camera_index && ga4_revive.seen_alive && body==ga4_revive.target &&
            *(BYTE *)(ULONG_PTR)(human+0x219) &&
            kbm1_u32(other+0x45c)==ga4_revive.overlay &&
            ga4_death_overlay(other)) {
            revive_overlay=1;
            continue;
        }
        if (kbm1_u32(other+0x45c) || kbm1_u32(other+0x468) || kbm1_u32(other+0x46c)) return 0;
    }
    *body_id = body;
    return 1;
}

/* Both callers are existing client callbacks, ahead of the input-device filter.
 * No engine calls during normal play after the settled living body has confirmed alive. */
static void ga1_sample(DWORD human, DWORD now) {
    DWORD body, id, sound, last_check;
    last_check = __atomic_load_n(&ga1_last_check,__ATOMIC_RELAXED);
    if (now-last_check < 250) return;
    __atomic_store_n(&ga1_last_check,now,__ATOMIC_RELAXED);
    DWORD event = __atomic_exchange_n(&ga3_bank_event,GA3_BANK_NONE,__ATOMIC_ACQ_REL);
    if (event != GA3_BANK_NONE) {
        if (event == GA3_BANK_DEAD && !ga3_bank_due && !ga1_pending)
            ga1_clear_observation();
        __atomic_store_n(&ga3_bank_due,event == GA3_BANK_DEAD,__ATOMIC_RELEASE);
    }
    if (!ga1_pending && !ga3_bank_due) return;
    if (!ga1_living_body(human,now,&body)) { ga1_clear_observation(); return; }
    id = kbm1_u32(human+4);
    if (id != ga1_human_id || body != ga1_body_id || now-last_check > 1000) {
        if (id != ga1_human_id || body != ga1_body_id) ga1_attempts = 0;
        ga1_human_id=id;
        ga1_body_id=body;
        ga1_stable_since=now;
        return;
    }
    if (now-ga1_stable_since < 250) return;
    /* Once the initial three submissions fail, allow a slow retry while
     * this same living player still needs recovery. */
    if (ga1_attempts >= 3 && now-ga2_last_attempt < 5000) return;
    sound = kbm1_u32(g_kbm1_base+0xe79030);
    if (!guide72_range(sound,14,0) || !*(BYTE *)(ULONG_PTR)(sound+13) ||
        !kbm1_u32(g_kbm1_base+0x155ae30)) return;
    if (ga1_attempts < 3) ++ga1_attempts;
    ga2_last_attempt = now;
    if (ga1_native(ga1_name(0xb46e24),ga1_name(0xb2d544)) == 1) {
        __atomic_store_n(&ga1_pending,0,__ATOMIC_RELEASE);
        __atomic_store_n(&ga3_bank_due,0,__ATOMIC_RELEASE);
        /* A later authored action is still in ga3_bank_event for the next poll. */
    }
}

static void ga1_observe(DWORD human) {
    DWORD now;
    if (!__atomic_load_n(&ga1_pending,__ATOMIC_ACQUIRE) &&
        !__atomic_load_n(&ga3_bank_event,__ATOMIC_ACQUIRE) &&
        !__atomic_load_n(&ga3_bank_due,__ATOMIC_ACQUIRE)) return;
    now = pGetTickCount();
    if (now-__atomic_load_n(&ga1_last_check,__ATOMIC_RELAXED) < 250 ||
        !ga1_try_enter(&ga1_lock)) return;
    ga1_sample(human,now);
    ga1_leave(&ga1_lock);
}

/* Retail's accepted target loop has already resolved each res'd biped and its
 * owner. This original lookup returns the previous caster on pawn+314. Keep
 * its return value and ABI, even for teammates and unrelated rooms. */
static void ga4_install_revive(DWORD base) {
    static const BYTE sequence[] = {0x8d,0x8e,0x14,3,0,0, 0xf3,0x0f,0x11,0x86,0x98,9,0,0,
        0xe8,0xa8,0x67,0xeb,0xff, 0x8b,0x7c,0x24,0x1c,0x3b,0xc7,0x74,0x12};
    DWORD site=base+0x4682c3,old=0,touched=0;
    BYTE replacement[5]={0xe8};
    if (!guide72_signature(site-14,sequence,sizeof(sequence))) return;
    ga4_resolve=(GA4_RESOLVE)(ULONG_PTR)(base+0x31ea70);
    *(DWORD *)(replacement+1)=(DWORD)(ULONG_PTR)ga4_resurrection_target-(site+5);
    if (!pbw1_write(site,replacement,&old,&touched)) {
        if (touched) pbw1_restore(site,sequence+14,old);
    }
}

static void ga3_install_bank(DWORD base) {
    static const BYTE before[]={0x8b,0x51,0x28,0x33,0xc0,0x8a,0x41,0x2c,0x50,0x8b,0x41,0x24,0x8b,0x0d};
    static const BYTE tail[]={0x52,0x50,0xe8,0x97,0xb3,0xfd,0xff,0xb8,1,0,0,0,0xc2,4,0};
    DWORD site=base+0x5c2b04,old=0,touched=0;
    BYTE replacement[5]={0xe8};
    if (!guide72_signature(base+0x5c2af0,before,sizeof(before)) ||
        kbm1_u32(base+0x5c2afe) != base+0x155ae34 ||
        !guide72_signature(site-2,tail,sizeof(tail))) return;
    ga3_native_apply=(GA3_APPLY_STATE)(ULONG_PTR)(base+0x59dea0);
    *(DWORD *)(replacement+1)=(DWORD)(ULONG_PTR)ga3_bank_apply-(site+5);
    if (!pbw1_write(site,replacement,&old,&touched) && touched)
        pbw1_restore(site,tail+2,old);
}

__declspec(noinline) static void ga1_install_hooks(void) {
    static const BYTE wrapper[] = {0x80,0x79,0x0d,0,0x74,0x12,0x8b,0x44,0x24,8,
        0x8b,0x4c,0x24,4,0x50,0x51,0xe8,0x4b,0x34,0x4b,0,0x83,0xc4,8,0xc2,8,0};
    static const BYTE human_dead[] = {0x83,0xec,8,0x8b,0x81,0x1c,1,0,0};
    static const BYTE smoke_write[]={0xf3,0x0f,0x11,0x86,0x84,0x09,0,0};
    static const WORD life[]={'l','i','f','e',0}, dead[]={'d','e','a','d',0}, alive[]={'a','l','i','v','e',0};
    DWORD base=g_kbm1_base,site=base+0xda270,old=0,touched=0;
    BYTE replacement[5]={0xe8,0,0,0,0};
    if (ga1_native || !g_kbm2_installed || !base || !ga1_enter || !ga1_leave || !ga1_try_enter || !pGetTickCount ||
        !pVirtualProtect || !g_guide72_flush ||
        !guide72_signature(base+0xda260,wrapper,sizeof(wrapper)) ||
        !guide72_signature(base+0x37e2a0,human_dead,sizeof(human_dead)) ||
        !guide72_signature(base+0x3d0d22,smoke_write,sizeof(smoke_write)) ||
        !guide72_signature(base+0xb46e24,(const BYTE *)life,sizeof(life)) ||
        !guide72_signature(base+0xb46e30,(const BYTE *)dead,sizeof(dead)) ||
        !guide72_signature(base+0xb2d544,(const BYTE *)alive,sizeof(alive))) return;
    ga1_native=(GA1_SET_STATE)(ULONG_PTR)(base+0x58d6c0);
    *(DWORD *)(replacement+1)=(DWORD)(ULONG_PTR)ga1_state-(site+5);
    if (!pbw1_write(site,replacement,&old,&touched)) {
        if (touched) pbw1_restore(site,wrapper+16,old);
        return;
    }
    ga3_install_bank(base);
    ga4_install_revive(base);
}

__declspec(noinline) static void ga1_install(void) {
    void *kernel;
    if (ga1_native || !pGetProcAddress) return;
    kernel = find_module("kernel32.dll");
    if (!kernel) return;
    ga1_enter=(GA1_LOCK_FN)pGetProcAddress(kernel,"AcquireSRWLockExclusive");
    ga1_leave=(GA1_LOCK_FN)pGetProcAddress(kernel,"ReleaseSRWLockExclusive");
    ga1_try_enter=(GA1_TRY_LOCK_FN)pGetProcAddress(kernel,"TryAcquireSRWLockExclusive");
    ga1_install_hooks();
}
