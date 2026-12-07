/* The race assets set the new base rate; Smoke's original upkeep is 0.10.
   This branch keeps that upkeep in force in the last half pip as well.
   The native code already computed room under the reservation-adjusted cap. */
static DWORD essence_do_upkeep, essence_skip_upkeep;
__declspec(naked) static void essence_smoke_room(void) { __asm {
    cmp dword ptr [esp+18h], 03e99999ah /* model base rate = 0.30f */
    jne original_rule
    cmp dword ptr [edi+80h], 03dcccccDh /* Dwarf Smoke upkeep = 0.10f */
    jne original_rule
    xorps xmm1, xmm1
    comiss xmm1, dword ptr [esp+1ch]
    jae skip
    jmp dword ptr [essence_do_upkeep]
original_rule:
    comiss xmm1, dword ptr [esp+1ch]
    ja skip
    jmp dword ptr [essence_do_upkeep]
skip:
    jmp dword ptr [essence_skip_upkeep]
}}
static void essence_install(void) {
    const DWORD base = ct_title_base();
    const DWORD site = base + 0x47dafd;
    static const BYTE expected[] = {0x0f,0x2f,0x4c,0x24,0x1c,0x77,0x38};
    BYTE jump[sizeof(expected)] = {0xe9,0,0,0,0,0x90,0x90};
    if (!base || !pVirtualProtect || !g_guide72_flush ||
        !guide72_signature(site,expected,sizeof(expected))) {
        append_line("DWARF ESSENCE: Smoke check unavailable");
        return;
    }
    essence_do_upkeep = base + 0x47db04;
    essence_skip_upkeep = base + 0x47db3c;
    *(DWORD *)(jump+1) = (DWORD)(ULONG_PTR)essence_smoke_room - (site+5);
    if (!guide72_patch(site,jump,sizeof(jump)))
        append_line("DWARF ESSENCE: Smoke check failed");
    else
        append_line("DWARF ESSENCE: Smoke upkeep verified and installed");
}

static void server_dwarf_install(void) {
    static LONG attempted;
    if (pVirtualProtect && g_guide72_flush && !__sync_lock_test_and_set(&attempted, 1))
        essence_install();
}
