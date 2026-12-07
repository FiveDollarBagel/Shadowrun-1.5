/* The PC shell sends mouse input to the hit-tested control, after applying
 * the current viewport transform. XM_CHAR and XM_INSERT_TEXT both reach the
 * same native edit handle. Keep the displayed draft intact until a whole
 * proposed edit has passed validation. */
typedef DWORD (STDCALL *RULE_ONE)(DWORD);
typedef int (STDCALL *RULE_POSITION)(DWORD,float*);
static DWORD rules_marker,rules_selected,rules_canonical[RULE_COUNT];
static int ui16_scale(DWORD,const float*);
static int rules_clip_read(WORD*);
static int rules_clip_write(const WORD*);
static int rules_active(void){
    if(!rules_bound||!g_host_owner||!g_fov_base)return 0;
    DWORD mgr=host_read(g_fov_base,0xdb63d8);
    return mgr&&!host_read(mgr,0x64)&&host_read(mgr,0x68)==g_host_owner;
}
static int rules_index(DWORD h){
    if(h)for(int i=RULE_DAMAGE;i<RULE_COUNT;i++)
        if(h==rules_controls[i]||h==rules_canonical[i])return i;
    return -1;
}
static void rules_marker_show(int show){
    if(rules_marker)((GUIDE72_SET_FN)(ULONG_PTR)(g_fov_base+GUIDE72_SHOW_RVA))(rules_marker,show);
}
static DWORD rules_length(const WORD *s){
    DWORD n=0;while(n<8&&s[n])++n;return n;
}
static void rules_select(int index){
    if(index<0){
        if(rules_selected)rules_marker_show(0);
        rules_selected=0;return;
    }
    DWORD h=rules_controls[index];rules_selected=h;
    if(!rules_marker)return;
    const WORD *s=host_edit_read(h);float pos[3],width=5.f;
    for(DWORD i=0;i<8&&s[i];i++)width+=s[i]=='.'?3.5f:7.6f;
    if(((RULE_POSITION)(ULONG_PTR)(g_fov_base+0x781211))(h,pos)<0)return;
    /* The Text presenter in both small edit skins starts at x=2. Its
     * 180 x 30 caption area and half-unit optical baseline determine the
     * selection center. The 36-unit button also contains its borders. */
    const float edit_scale=.65f,highlight_height=16.f;
    pos[0]+=(2.f+180.f*.5f)*edit_scale-width*.5f;
    pos[1]+=(30.f*.5f+.5f)*edit_scale-highlight_height*.5f;
    float scale[3]={width/12.f,highlight_height/12.f,1.f};
    ((RULE_POSITION)(ULONG_PTR)(g_fov_base+0x781239))(rules_marker,pos);
    ui16_scale(rules_marker,scale);rules_marker_show(s[0]!=0);
}
static void rules_check_focus(void){
    if(!rules_active()){rules_select(-1);return;}
    DWORD h=((RULE_ONE)(ULONG_PTR)(g_fov_base+0x7809a0))(255);
    if(rules_index(h)!=rules_index(rules_selected))rules_select(-1);
}
static DWORD rules_caret(DWORD h,int write,DWORD n){
    DWORD evt[]={20,write?0x7eb:0x7ea,0,4,(DWORD)(ULONG_PTR)&n};
    ((HOST_XUI_SEND)(ULONG_PTR)(g_fov_base+GUIDE72_SEND_RVA))(h,evt);
    return n;
}
/* Empty and a leading/trailing decimal point are valid *drafts*. Apply
 * still enforces the setting's full numeric range and final syntax. */
static int rules_draft_syntax(const WORD *s,DWORD scale){
    DWORD before=0,after=0,limit=scale==100?2:scale==10?1:0;int point=0;
    for(;*s;s++){
        if(*s=='.'&&!point&&limit){point=1;continue;}
        if(*s<'0'||*s>'9')return 0;
        if(point){if(++after>limit)return 0;}
        else if(++before>5)return 0;
    }
    return 1;
}
static void rules_replace(int index,DWORD first,DWORD last,const WORD *insert){
    DWORD h=rules_controls[index];const WORD *old=host_edit_read(h);
    DWORD len=rules_length(old),count=rules_length(insert),n=0;WORD draft[9];
    if(first>last||last>len||len-last+first+count>(rules_fields[index].scale==1?5:7))return;
    for(DWORD i=0;i<first;i++)draft[n++]=old[i];
    for(DWORD i=0;i<count;i++)draft[n++]=insert[i];
    for(DWORD i=last;i<len;i++)draft[n++]=old[i];
    draft[n]=0;
    if(!rules_draft_syntax(draft,rules_fields[index].scale))return;
    host_edit_text(h,draft);rules_caret(h,1,first+count);rules_select(-1);
}
static void rules_insert(int index,const WORD*text,DWORD pos){
    if(!text||!text[0])return;
    DWORD h=rules_controls[index],len=rules_length(host_edit_read(h));
    if(rules_selected==h)rules_replace(index,0,len,text);
    else if(pos<=len)rules_replace(index,pos,pos,text);
}
static int rules_key(int i,DWORD key,DWORD mods){
    DWORD h=rules_controls[i],len=rules_length(host_edit_read(h)),pos;
    int selected=rules_selected==h;
    if(mods&4){
        if(key=='A'){rules_select(i);return 1;}
        if(key=='V'){WORD data[9];if(rules_clip_read(data))rules_insert(i,data,rules_caret(h,0,len));return 1;}
        if(selected&&(key=='C'||key=='X')){
            if(rules_clip_write(host_edit_read(h))&&key=='X')rules_replace(i,0,len,L"");return 1;
        }
    }
    if(key==0x2d&&(mods&2))return rules_key(i,'V',4);
    if(key==0x2e){
        pos=rules_caret(h,0,len);
        if(selected)rules_replace(i,0,len,L"");
        else if(pos<len)rules_replace(i,pos,pos+1,L"");
        return 1;
    }
    if(key==0x25||key==0x27||key==0x24||key==0x23){
        pos=rules_caret(h,0,len);if(pos>len)pos=len;
        if(key==0x24||(selected&&key==0x25))pos=0;
        else if(key==0x23||(selected&&key==0x27))pos=len;
        else if(key==0x25&&pos)pos--;
        else if(key==0x27&&pos<len)pos++;
        rules_select(-1);rules_caret(h,1,pos);return 1;
    }
    return 0;
}
static int rules_input_event(DWORD h,DWORD *evt){
    DWORD msg=evt[1];
    if(msg!=0x30&&msg!=0x32&&msg!=0x24&&msg!=0x26&&msg!=0x2d)return 0;
    if(!rules_active())return 0;
    DWORD *p=(DWORD*)(ULONG_PTR)evt[4];if(!p)return 0;
    int i=rules_index(h);
    if(msg==0x30||msg==0x32){
        if(evt[3]>=4&&p[0]==1)rules_select(i);
        return 0; /* retail still receives the click and sets focus */
    }
    if(i<0)return 0;
    if(msg==0x24)return evt[3]>=16&&rules_key(i,p[0],p[2]);
    if(msg==0x2d){
        if(evt[3]>=8)rules_insert(i,(const WORD*)(ULONG_PTR)p[1],p[0]);
        return 1;
    }
    if(evt[3]<12)return 0;
    WORD ch=(WORD)p[0];DWORD field=rules_controls[i];
    if(ch==8){
        DWORD len=rules_length(host_edit_read(field)),pos=rules_caret(field,0,len);
        if(rules_selected==field)rules_replace(i,0,len,L"");
        else if(pos&&pos<=len)rules_replace(i,pos-1,pos,L"");
    }else if(ch>=' '&&!(p[1]&4)){
        WORD text[2]={ch,0};rules_insert(i,text,rules_caret(field,0,0));
    }
    return 1;
}
