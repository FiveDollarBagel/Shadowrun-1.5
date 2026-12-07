/* ControllerProfile resource reader. The title loads its keyboard presets here
 * before building a player's controls. Saved player settings use a separate
 * reader. The game's allocation owns the entries for the lifetime of the asset. */
typedef struct { DWORD key, action; } KD1_BINDING;
typedef struct { KD1_BINDING *rows; DWORD count; } KD1_BINDINGS;
typedef DWORD (CDECL *KD1_READ)(DWORD stream, KD1_BINDINGS *bindings);
static KD1_READ kd1_native_read;

static void kd1_remove_duplicate_drop(KD1_BINDINGS *bindings){
    enum { KEY_Y=0x2e, KEY_G=0x3b, KEYBOARD_DROP_WEAPON=0x4e };
    DWORD expected, hash=2166136261UL, count=bindings->count;
    KD1_BINDING *rows=bindings->rows;
    /* Hash the complete key/action table to recognize only the three supplied
     * keyboard presets that bind both Y and G to Drop Weapon. */
    switch(count){
        case 50: expected=0x8601a216UL; break; /* mousekey */
        case 58: expected=0x343c7ab6UL; break; /* mousekey_mantis */
        case 49: expected=0xf4d4f9d8UL; break; /* mousekey_radial_rmb */
        default: return;
    }
    if(!guide72_range((DWORD)(ULONG_PTR)rows,count*sizeof(*rows),1))return;
    for(DWORD i=0;i<count*sizeof(*rows);++i)hash=(hash^((BYTE*)rows)[i])*16777619UL;
    if(hash!=expected)return;
    for(DWORD i=1;i<count;++i){
        if(rows[i].key!=KEY_G || rows[i].action!=KEYBOARD_DROP_WEAPON ||
           rows[i-1].key!=KEY_Y || rows[i-1].action!=KEYBOARD_DROP_WEAPON)continue;
        for(DWORD j=i+1;j<count;++j)rows[j-1]=rows[j];
        bindings->count=count-1;
        return;
    }
}
static DWORD CDECL kd1_read_preset(DWORD stream,KD1_BINDINGS *bindings){
    DWORD result=kd1_native_read(stream,bindings);
    kd1_remove_duplicate_drop(bindings);
    return result;
}
static int sync1_patch_call(BYTE*,const BYTE[5],DWORD);
static int kd1_apply(BYTE *base,MU1_FLUSH flush){
    /* lea eax,[ebp+64h]; push eax; push ebx; call read_bindings; mov ecx,[esp+28h] */
    static const BYTE site[]={0x8d,0x45,0x64,0x50,0x53,0xe8,0x8b,0x28,0xfd,0xff,0x8b,0x4c,0x24,0x28};
    static const BYTE reader[]={0x53,0x8b,0x5c,0x24,0x08,0x8b,0x03,0x8b,0x50,0x18};
    if(!base || !pVirtualProtect || !flush)return 0;
    BYTE *call=base+0x36dcc0;
    if(!guide72_signature((DWORD)(ULONG_PTR)(call-5),site,sizeof(site)) ||
       !guide72_signature((DWORD)(ULONG_PTR)(base+0x340550),reader,sizeof(reader)))return 0;
    kd1_native_read=(KD1_READ)(base+0x340550);
    if(!sync1_patch_call(call,site+5,(DWORD)(ULONG_PTR)kd1_read_preset))return 0;
    if(!flush((HANDLE)(ULONG_PTR)0xffffffffUL,call,5)){
        BYTE installed[5];
        memcpy(installed,call,5);
        sync1_patch_call(call,installed,(DWORD)(ULONG_PTR)kd1_native_read);
        flush((HANDLE)(ULONG_PTR)0xffffffffUL,call,5);
        return 0;
    }
    return 1;
}
static void kd1_install(void){
    if(!pGetProcAddress&&!init_kernel())return;
    HMODULE kernel=find_module("kernel32.dll");
    MU1_FLUSH flush=kernel?(MU1_FLUSH)pGetProcAddress(kernel,"FlushInstructionCache"):0;
    BYTE *base=*(BYTE**)((BYTE*)get_peb()+8);
    append_line(kd1_apply(base,flush)?"KD1 keyboard preset reader ready":"KD1 keyboard preset reader unavailable");
}
