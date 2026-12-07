/* Shadowrun.exe 46A64663. WeaponUpdate's writer emits a 1-bit presence flag
 * and payload for the first nine ready records for this recipient, then a stop
 * bit. Its stock commit skipped the batch counter when freeing a record. */
typedef struct { DWORD recipients, bits; } WEAPON_EVENT_HEADER;
typedef struct { WEAPON_EVENT_HEADER **first, **end; } WEAPON_EVENT_RANGE;
typedef void (__attribute__((thiscall)) *WEAPON_EVENT_FRAME)(void *,void *,void *,void *);
typedef void (__attribute__((thiscall)) *WEAPON_EVENT_DESTROY)(WEAPON_EVENT_HEADER *);
typedef void (STDCALL *WEAPON_EVENT_FREE)(WEAPON_EVENT_HEADER *,DWORD);
static DWORD weapon_event_base;

static DWORD weapon_event_batch(void *update, void *peer, int commit){
    WEAPON_EVENT_RANGE *range=(WEAPON_EVENT_RANGE *)((BYTE *)update+0x27c);
    WEAPON_EVENT_HEADER **read=range->first, **write=range->first;
    DWORD bit=1UL<<(*(DWORD *)((BYTE *)peer+0x50)&31);
    DWORD bits=1, selected=0;
    for(;read!=range->end && selected<9;++read){
        WEAPON_EVENT_HEADER *event=*read;
        if((event->recipients & bit) && event->bits){
            ++selected;
            bits+=1+event->bits;
            if(commit){
                event->recipients &= ~bit;
                if(!event->recipients){
                    ((WEAPON_EVENT_DESTROY)(weapon_event_base+0x53b390))(event);
                    ((WEAPON_EVENT_FREE)(weapon_event_base+0x66680))(event,*(DWORD *)(weapon_event_base+0xde86d8));
                    continue;
                }
            }
        }
        if(write!=read) *write=*read;
        ++write;
    }
    /* Compact only when this recipient was the last owner of a sent record. */
    if(write!=read){
        while(read!=range->end) *write++=*read++;
        range->end=write;
    }
    return bits;
}
static DWORD __attribute__((thiscall)) weapon_event_size(void *update,void *peer){
    return weapon_event_batch(update,peer,0);
}
static void __attribute__((thiscall)) weapon_event_commit(void *update,void *stream,void *frame,void *peer){
    ((WEAPON_EVENT_FRAME)(weapon_event_base+0x45cd80))(update,stream,frame,peer);
    weapon_event_batch(update,peer,1);
}
/* All selected vtable slots share one read-only page. The writer, wire format,
 * receiver, timeout, and peer disconnect methods continue to use game code. */
__declspec(noinline) static void weapon_event_install(DWORD base){
    DWORD *table=(DWORD *)(base+0xb5fa44),old,discard;
    if(!base||!pVirtualProtect||!guide72_range((DWORD)table,0x3c,0)) return;
    if(table[0x10/4]!=base+0x53d5a0 || table[0x14/4]!=base+0x53dcf0 ||
       table[0x18/4]!=base+0x53e4b0 || table[0x38/4]!=base+0x53d840) return;
    if(!pVirtualProtect(table,0x3c,0x04,&old)) return;
    weapon_event_base=base;
    table[0x38/4]=(DWORD)weapon_event_size;
    table[0x14/4]=(DWORD)weapon_event_commit;
    pVirtualProtect(table,0x3c,old,&discard);
}
