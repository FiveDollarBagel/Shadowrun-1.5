/* Model identifiers from the retail game.toc. Both halves must match. */
static const char * const ability_labels[] = { "untracked",
    "rocket/events/noammo",
    "resurrection/precast",
    "resurrection/cast",
    "resurrection/fail",
    "rocket/projectile/events/impact",
    "rocket/events/zoomed.fire",
    "rocket/projectile/events/near_miss",
    "rocket/projectile/zoomed.entity",
    "resurrection/human.resurrected",
    "rocket/events/fire",
    "rocket/projectile/events/travel",
    "resurrection/elf.resurrected",
    "rocket/projectile/entity",
    "tree/projectile/events/travel",
    "tree/projectile/events/inpact",
    "tree/manifestation/entity",
    "tree/events/precast",
    "rocket/projectile/events/zoomed.travel",
    "tree/manifestation/events/spawn",
    "tree/projectile/entity",
    "rocket/projectile/events/detonation",
    "resurrection/precast_hand",
    "resurrection/troll.resurrected",
    "resurrection/dwarf.resurrected",
    "rocket/projectile/events/detonation.shockwave",
    "tree/events/cast",
    "tree/events/fail",
};
static __attribute__((always_inline,target("no-sse,no-sse2,no-mmx"))) inline DWORD ability_model(DWORD low,DWORD high) {
    switch(low) {
    case 0x9d7091e3UL: return high==0x1c5b139bUL ? 1 : 0; /* rocket/events/noammo */
    case 0x536ba2b6UL: return high==0x1cca5c07UL ? 2 : 0; /* resurrection/precast */
    case 0xd38fbe26UL: return high==0x1cf212a6UL ? 3 : 0; /* resurrection/cast */
    case 0xc4e593b7UL: return high==0x1e5cf78cUL ? 4 : 0; /* resurrection/fail */
    case 0xa4be6550UL: return high==0x20833c10UL ? 5 : 0; /* rocket/projectile/events/impact */
    case 0x325318bbUL: return high==0x2a0e46b3UL ? 6 : 0; /* rocket/events/zoomed.fire */
    case 0xb828d1eeUL: return high==0x30fdff82UL ? 7 : 0; /* rocket/projectile/events/near_miss */
    case 0x3ef60a55UL: return high==0x342549b1UL ? 8 : 0; /* rocket/projectile/zoomed.entity */
    case 0xc43881b1UL: return high==0x36453eb4UL ? 9 : 0; /* resurrection/human.resurrected */
    case 0x66410c63UL: return high==0x451708a7UL ? 10 : 0; /* rocket/events/fire */
    case 0x2506e789UL: return high==0x5c82522cUL ? 11 : 0; /* rocket/projectile/events/travel */
    case 0x748f8c68UL: return high==0x676216ebUL ? 12 : 0; /* resurrection/elf.resurrected */
    case 0xd2f0d9e3UL: return high==0x6772e538UL ? 13 : 0; /* rocket/projectile/entity */
    case 0x533be4a7UL: return high==0x6ba5e302UL ? 14 : 0; /* tree/projectile/events/travel */
    case 0xfdfd5856UL: return high==0x6eecac94UL ? 15 : 0; /* tree/projectile/events/inpact */
    case 0x11ee9473UL: return high==0x704dc05fUL ? 16 : 0; /* tree/manifestation/entity */
    case 0x5aca5123UL: return high==0x7ff93253UL ? 17 : 0; /* tree/events/precast */
    case 0xf34f4c3cUL: return high==0x820a7741UL ? 18 : 0; /* rocket/projectile/events/zoomed.travel */
    case 0x0ce2e9bdUL: return high==0x9aa49c25UL ? 19 : 0; /* tree/manifestation/events/spawn */
    case 0xdcc79e43UL: return high==0xac66cde9UL ? 20 : 0; /* tree/projectile/entity */
    case 0xe7280259UL: return high==0xad79719fUL ? 21 : 0; /* rocket/projectile/events/detonation */
    case 0x3cb326a5UL: return high==0xb4f2e255UL ? 22 : 0; /* resurrection/precast_hand */
    case 0xac4e486fUL: return high==0xbbc51f5fUL ? 23 : 0; /* resurrection/troll.resurrected */
    case 0xd002291dUL: return high==0xc8a24064UL ? 24 : 0; /* resurrection/dwarf.resurrected */
    case 0x65a287ffUL: return high==0xcbe45bc9UL ? 25 : 0; /* rocket/projectile/events/detonation.shockwave */
    case 0x4b616fa3UL: return high==0xd827772dUL ? 26 : 0; /* tree/events/cast */
    case 0x6d31ed28UL: return high==0xe511d4d8UL ? 27 : 0; /* tree/events/fail */
    default: return 0;
    }
}
