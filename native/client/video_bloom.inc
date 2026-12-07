/* Client video options. The renderer reads a single preference alongside the
 * device's native bloom capability. Menu input and persistence run on the UI path. */
#include "video_bloom_assets.inc"
static DWORD video_installed, video_owner, video_spinner;
static DWORD video_native_flag, video_set_index;
static volatile DWORD video_bloom = 1;
/* The native focus handler plays a help frame named after the focused row.
 * ListHighDR_1 is an authored, unused frame in both Advanced Video skins.
 * Its XuiText is a child of the help control's visual, not of the scene. */
static const unsigned short video_row_id[]=L"ListHighDR_1";
static void video_help_report(unsigned stage,const char *message){
    static DWORD reported;
    DWORD bit=1UL<<stage;
    if (!(reported&bit) && pCreateFileA) {
        reported|=bit;
        trace_write(message);
    }
}
static int video_same_text(const unsigned short *left,const unsigned short *right){
    if (!left || !right) return 0;
    while (*left && *left==*right) { ++left; ++right; }
    return *left==*right;
}
static void video_write_help(DWORD visual){
    typedef int (STDCALL *FindChild)(DWORD,const unsigned short*,DWORD*);
    typedef int (STDCALL *SetText)(DWORD,const unsigned short*);
    typedef const unsigned short *(STDCALL *GetText)(DWORD);
    const unsigned short *caption=video_bloom ? L"Bloom is on. Bright areas have a soft glow."
        : L"Bloom is off. Turn it on to add a soft glow around bright areas.";
    GetText get_text=(GetText)(ULONG_PTR)(g_fov_base+0x781a6f);
    DWORD label=0;
    if (((FindChild)(ULONG_PTR)(g_fov_base+0x7813d2))(visual,L"txt_help_settings_video_advanced5",&label)<0 || !label) {
        video_help_report(1,"VIDEO Bloom help text element unavailable\r\n");
        return;
    }
    if (video_same_text(get_text(label),caption)) return;
    if (((SetText)(ULONG_PTR)(g_fov_base+0x781a47))(label,caption)>=0 &&
        video_same_text(get_text(label),caption)) {
        if (video_bloom) video_help_report(2,"VIDEO Bloom On help text verified\r\n");
        else video_help_report(3,"VIDEO Bloom Off help text verified\r\n");
        return;
    }
    video_help_report(4,"VIDEO Bloom help text readback failed\r\n");
}
static void video_help_caption(DWORD owner){
    typedef int (STDCALL *GetVisual)(DWORD,DWORD*);
    DWORD help=*(DWORD*)(ULONG_PTR)(owner+0x1c), visual=0;
    if (!help || ((GetVisual)(ULONG_PTR)(g_fov_base+0x782e9b))(help,&visual)<0 || !visual) {
        video_help_report(0,"VIDEO Bloom help visual unavailable\r\n");
        return;
    }
    video_write_help(visual);
}
/* Mouse hit-testing can play a help frame before focus changes, or after XUI
 * has recreated its skin. Resolve the caption on the visual about to be shown.
 * Other frames keep their native lookup result and text. */
static int STDCALL video_find_help_frame(DWORD visual,const unsigned short *name,int *frame){
    typedef int (STDCALL *FindFrame)(DWORD,const unsigned short*,int*);
    int result=((FindFrame)(ULONG_PTR)(g_fov_base+0x7816c7))(visual,name,frame);
    if (result>=0 && frame && *frame==40 && video_same_text(name,video_row_id))
        video_write_help(visual);
    return result;
}

__declspec(naked) static void video_test_bloom(void){__asm{
    cmp dword ptr [video_bloom],0
    je finished
    push eax
    mov eax,dword ptr [video_native_flag]
    cmp byte ptr [eax],0
    pop eax
finished:
    ret
}}

static void video_load(void){
    char value[8] = {0};
    if (pGetPrivateProfileStringA && g_fov_path[0])
        pGetPrivateProfileStringA("Video","Bloom","1",value,sizeof(value),g_fov_path);
    video_bloom = !(value[0]=='0' && value[1]==0);
}
static void video_choose(DWORD owner, DWORD sender, int index){
    if (!sender || sender!=video_spinner || owner!=video_owner || (unsigned)index>1)
        return;
    if ((DWORD)index==video_bloom) return;
    video_bloom = index;
    video_help_caption(owner);
    if (fov_write_ini && g_fov_path[0] &&
        !fov_write_ini("Video","Bloom",index?"1":"0",g_fov_path))
        append_line("Video Settings could not save Bloom");
}

/* Native SRSpinner uses EAX for the control and ESI for its selection. */
__declspec(naked) static int CDECL video_select(DWORD control,int index){__asm{
    push esi
    mov eax,[esp+8]
    mov esi,[esp+12]
    call dword ptr [video_set_index]
    pop esi
    ret
}}
static DWORD video_child(DWORD owner,const unsigned short *name){
    typedef int (__thiscall *BindChild)(DWORD,const unsigned short*,DWORD*);
    DWORD handle=0;
    if (((BindChild)(ULONG_PTR)(g_fov_base+0x27b20))(owner,name,&handle)<0 || handle==0xffffffffUL) return 0;
    return handle;
}
static void video_bind(DWORD owner){
    DWORD handle;
    video_owner=0;
    video_spinner=0;
    if (!video_installed) return;
    handle=video_child(owner,video_row_id);
    if (!handle) {
        video_help_report(5,"VIDEO Bloom row unavailable\r\n");
        return;
    }
    if (video_select(handle,(int)video_bloom)<0) return;
    video_owner=owner;
    video_spinner=handle;
    video_help_caption(owner);
}
static void video_reset(DWORD owner){
    if (owner!=video_owner || !video_spinner) return;
    if (video_select(video_spinner,1)>=0)
        video_choose(owner,video_spinner,1);
}
/* Only the Advanced scene dispatch table points to these wrappers. Its
 * native handlers use thiscall, with the scene in ECX. */
typedef int (__thiscall *VideoOpen)(DWORD,DWORD,DWORD);
typedef int (__thiscall *VideoNotify)(DWORD,DWORD,DWORD,DWORD);

static int __fastcall video_advanced_open(DWORD owner,DWORD unused,DWORD a,DWORD b){
    int result;
    video_owner=video_spinner=0;
    result=((VideoOpen)(ULONG_PTR)(g_fov_base+0x343a0))(owner,a,b);
    if (result>=0) video_bind(owner);
    return result;
}
static int __fastcall video_advanced_select(DWORD owner,DWORD unused,DWORD sender,DWORD event,DWORD handled){
    if (event && owner==video_owner && sender && sender==video_spinner)
        video_choose(owner,sender,*(const int*)(ULONG_PTR)event);
    return ((VideoNotify)(ULONG_PTR)(g_fov_base+0x344a0))(owner,sender,event,handled);
}
static int __fastcall video_advanced_focus(DWORD owner,DWORD unused,DWORD sender,DWORD event,DWORD handled){
    if (owner==video_owner && sender && sender==video_spinner) {
        video_help_caption(owner);
        video_help_report(6,"VIDEO Bloom help row focused\r\n");
    }
    return ((VideoNotify)(ULONG_PTR)(g_fov_base+0x34450))(owner,sender,event,handled);
}
static int __fastcall video_advanced_press(DWORD owner,DWORD unused,DWORD sender,DWORD event,DWORD handled){
    if (owner==video_owner && sender && sender==*(DWORD*)(ULONG_PTR)(owner+0x18))
        video_reset(owner);
    return ((VideoNotify)(ULONG_PTR)(g_fov_base+0x34c40))(owner,sender,event,handled);
}

/* Replace the identified Advanced asset after the normal UI resource pass. */
static void CDECL video_scene(DWORD *frame){
    typedef BYTE *(STDCALL *Alloc)(DWORD);
    typedef void (STDCALL *Free)(void*);
    typedef LONG (STDCALL *Unlock)(DWORD,void*);
    const BYTE *asset=video_scene_advanced;
    DWORD size=frame[-5], hash=2166136261UL, new_size=sizeof(video_scene_advanced), i;
    BYTE *source=(BYTE*)(ULONG_PTR)frame[-1], *copy;
    if (!video_installed || size!=3156) return;
    if (!source || !guide72_range(frame[-1],size,0)) return;
    for (i=0;i<size;i++) hash=(hash^source[i])*16777619UL;
    if (hash!=0xc283d1acUL) return;
    copy=((Alloc)(ULONG_PTR)(g_fov_base+0x27700))(new_size);
    if (!copy) return;
    for (i=0;i<new_size;i++) copy[i]=asset[i];
    if (frame[-2] && frame[-6]) {
        if (((Unlock)(ULONG_PTR)(g_fov_base+0x7868c7))(frame[-2],source)<0) {
            ((Free)(ULONG_PTR)(g_fov_base+0x27720))(copy);
            return;
        }
    } else ((Free)(ULONG_PTR)(g_fov_base+0x27720))(source);
    frame[-6]=0;
    frame[-5]=new_size;
    frame[-1]=(DWORD)(ULONG_PTR)copy;
}
static void video_install(DWORD base){
    const DWORD sites[]={0x3cc44b,0x3cc9ea,0xb0c0e4,0xb0c104,0xb0c0e8,0xb0c0ec,0x782f26};
    const DWORD native[]={0x343a0,0x344a0,0x34c40,0x34450};
    const BYTE length[]={7,7,4,4,4,4,5};
    const BYTE branches[2][2]={{0x74,0x10},{0x74,0x50}};
    const void *wrappers[]={video_advanced_open,video_advanced_select,video_advanced_press,video_advanced_focus};
    BYTE old[7][7]={{0x80,0x3d},{0x80,0x3d}};
    BYTE patch[7][7]={{0xe8,0,0,0,0,0x90,0x90},{0xe8,0,0,0,0,0x90,0x90}};
    DWORD i;
    if (video_installed) return;
    video_native_flag=base+0x1542f98;
    video_set_index=base+0x34170;
    for (i=0;i<2;i++) {
        *(DWORD*)(old[i]+2)=video_native_flag;
        *(DWORD*)(patch[i]+1)=(DWORD)(ULONG_PTR)video_test_bloom-(base+sites[i]+5);
        if (!guide72_signature(base+sites[i]+7,branches[i],2)) return;
    }
    for (i=0;i<sizeof(native)/sizeof(native[0]);i++) {
        *(DWORD*)old[i+2]=base+native[i];
        *(DWORD*)patch[i+2]=(DWORD)(ULONG_PTR)wrappers[i];
    }
    old[6][0]=patch[6][0]=0xe8;
    *(DWORD*)(old[6]+1)=0x7816c7-(sites[6]+5);
    *(DWORD*)(patch[6]+1)=(DWORD)(ULONG_PTR)video_find_help_frame-(base+sites[6]+5);
    for (i=0;i<sizeof(sites)/sizeof(sites[0]);i++) if (!guide72_signature(base+sites[i],old[i],length[i])) return;
    for (i=0;i<sizeof(sites)/sizeof(sites[0]);i++) {
        if (!guide72_patch(base+sites[i],patch[i],length[i])) {
            while (i) {--i;guide72_patch(base+sites[i],old[i],length[i]);}
            return;
        }
    }
    video_load();
    video_installed=1;
}
