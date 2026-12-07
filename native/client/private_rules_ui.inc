enum { RULE_GUARD, RULE_MEGA, RULE_ESSENCE, RULE_CASH, RULE_AMMO, RULE_DAMAGE, RULE_GROUND, RULE_AIR, RULE_ACCURACY, RULE_ELF, RULE_DWARF, RULE_HUMAN, RULE_TROLL, RULE_PISTOL, RULE_SMG, RULE_RIFLE, RULE_SHOTGUN, RULE_MINI, RULE_SNIPER, RULE_ROCKET, RULE_TIMER, RULE_COUNT };
typedef struct { WORD value[RULE_COUNT]; } RULE_SET;
static const struct {const WORD *id,*label;WORD original,min,max,scale;} rules_fields[RULE_COUNT]={
#include "rule_fields.inc"
};
static DWORD rules_controls[RULE_COUNT],rules_ready,rules_open_epoch,rules_bound;
static RULE_SET rules_edit,rules_host,rules_client,rules_next;
static DWORD rules_draft,rules_reset_button;
static int rules_view_snapshot(RULE_SET *out);
static DWORD rules_change_count(const RULE_SET *set){
    DWORD n=0;
    for(DWORD i=0;i<RULE_COUNT;i++)if(set->value[i]!=rules_fields[i].original)++n;
    return n;
}
static DWORD rules_read(DWORD *epoch);
static int rules_commit_locked(int edit,DWORD epoch,DWORD bits);
static void rules_cancel_create(void);
static void rules_defaults(RULE_SET *s){for(DWORD i=0;i<RULE_COUNT;i++)s->value[i]=rules_fields[i].original;}
static DWORD rules_flags(const RULE_SET *s){
    DWORD b=(!s->value[RULE_GUARD])|(s->value[RULE_MEGA]<<4)|(s->value[RULE_ESSENCE]<<5)|(s->value[RULE_CASH]<<6)|(s->value[RULE_AMMO]<<7);
    for(DWORD i=RULE_DAMAGE;i<RULE_COUNT;i++)if(s->value[i]!=rules_fields[i].original){b|=1UL<<17;break;}
    return b;
}
static int rules_range(const RULE_SET *s){
    for(DWORD i=0;i<RULE_COUNT;i++)if(s->value[i]<rules_fields[i].min||s->value[i]>rules_fields[i].max)return 0;
    return 1;
}
static int rules_number(const WORD *s,DWORD *out){
    DWORD n=0,i=0;if(!s||!*s)return 0;
    for(;s[i];i++){if(i>=5||s[i]<'0'||s[i]>'9')return 0;n=n*10+s[i]-'0';}
    *out=n;return 1;
}
static void rules_wide(WORD *dest,DWORD n){
    WORD tmp[10];DWORD i=0;do{tmp[i++]='0'+n%10;n/=10;}while(n);
    while(i)*dest++=tmp[--i];*dest=0;
}
/* The editor, the read-only guest page and reset all use the same units.
 * Values in the session snapshot are exact integer multiples of 1/scale HP. */
static void rules_value_text(WORD *out,DWORD i,DWORD n){
    DWORD scale=rules_fields[i].scale,rest=n%scale;
    rules_wide(out,n/scale);
    if(!rest)return;
    while(*out)out++;
    *out++='.';
    for(DWORD place=scale/10;rest&&place;place/=10){
        *out++=(WORD)('0'+rest/place);
        rest%=place;
    }
    *out=0;
}
static int rules_parse_value(const WORD *s,DWORD i,DWORD *out){
    DWORD scale=rules_fields[i].scale;
    if(scale==1)return rules_number(s,out);
    if(!s||!*s)return 0;
    DWORD whole=0,fraction=0,digits=0,place=scale;
    while(*s>='0'&&*s<='9'){
        if(++digits>5)return 0;
        whole=whole*10+*s++-'0';
    }
    if(*s=='.'){
        for(s++;*s>='0'&&*s<='9';s++){
            place/=10;if(!place)return 0;
            fraction+=(*s-'0')*place;digits++;
        }
    }
    if(!digits||*s)return 0;
    *out=whole*scale+fraction;return 1;
}
static void rules_show_value(DWORD i){
    DWORD h=rules_controls[i];
    if(i<RULE_DAMAGE)host_caption(h,rules_edit.value[i]?L"On":L"Off");
    else {WORD text[12];rules_value_text(text,i,rules_edit.value[i]);host_edit_text(h,text);}
}
#include "rules_number_input.inc"
static void rules_open(DWORD owner){
    rules_selected=0;rules_marker=host_bind(owner,L"NumberSelection");
    rules_marker_show(0);
    rules_draft=rules_read(&rules_open_epoch);
    if(!g_host_edit){rules_cancel_create();rules_defaults(&rules_edit);rules_draft=0;}
    rules_reset_button=host_bind(owner,L"XboxXButton");
    rules_bound=rules_ready;
    for(DWORD i=0;i<RULE_COUNT;i++){
        rules_controls[i]=host_bind(owner,rules_fields[i].id);if(!rules_controls[i])rules_bound=0;
        rules_canonical[i]=rules_controls[i]?((RULE_ONE)(ULONG_PTR)(g_fov_base+0x775ba6))(rules_controls[i]):0;
        rules_show_value(i);
    }
    if(rules_bound)host_text(g_host_help,L"Click a number to replace it. Gun damage is in HP.");
}
static int rules_press(DWORD sender){
    if(!rules_bound||!sender)return 0;
    for(DWORD i=0;i<RULE_DAMAGE;i++)if(sender==rules_controls[i]){
        rules_edit.value[i]^=1;host_caption(sender,rules_edit.value[i]?L"On":L"Off");return 1;
    }
    return 0;
}
static int rules_collect(void){
    if(!rules_ready)return 1;
    if(!rules_bound){host_text(g_host_help,L"Match settings could not be loaded.");return 0;}
    RULE_SET set=rules_edit;
    for(DWORD i=RULE_DAMAGE;i<RULE_COUNT;i++){
        DWORD n=0;if(!rules_parse_value(host_edit_read(rules_controls[i]),i,&n)||n<rules_fields[i].min||n>rules_fields[i].max){
            WORD msg[120],lo[12],hi[12];DWORD w=0;
            const WORD *pieces[]={rules_fields[i].label,rules_fields[i].scale==1?L" accepts whole numbers from ":rules_fields[i].scale==10?L" accepts up to 1 decimal from ":L" accepts up to 2 decimals from ",lo,L" to ",hi,L"."};
            rules_value_text(lo,i,rules_fields[i].min);rules_value_text(hi,i,rules_fields[i].max);
            for(DWORD j=0;j<6;j++)for(const WORD *p=pieces[j];*p&&w<119;p++)msg[w++]=*p;
            msg[w]=0;host_text(g_host_help,msg);host_edit_focus(g_host_owner,rules_controls[i]);return 0;
        }
        set.value[i]=(WORD)n;
    }
    rules_edit=set;rules_draft=rules_flags(&set);return 1;
}
