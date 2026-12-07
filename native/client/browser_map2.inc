/* BM2: presentation fallback only. Native row identity is copied at
   45915C..459164 from parsed+8/+C into output+0/+4. Match both words
   against the exact identity emitted by loc_fill_rows. Never put map text
   into the dedicated password/MOTD properties. */
static int bm2_missing(const WCHAR16 *s){
    return !s || !s[0] || (s[0]=='?' && s[1]=='?' && s[2]=='?' && !s[3]);
}
static int bm2_text(WCHAR16 *out,const char *in,DWORD cap){
    DWORD i;
    for(i=0;i<cap;i++){
        BYTE c=(BYTE)in[i];
        if(!c){out[i]=0;return i!=0;}
        if(c<32 || c>126)return 0;
        out[i]=(WCHAR16)c;
    }
    return 0;
}
static void bm2_row_fallback(BYTE *row){
    DWORD i,n=g_srd_match_count,found=SRD_MAX_MATCHES,lo,hi;
    WCHAR16 map[32],mode[24];
    typedef void (__thiscall *BM2_ASSIGN)(void*,const WCHAR16*);
    BM2_ASSIGN assign=(BM2_ASSIGN)(ULONG_PTR)g_m1984_assign;
    if(!row || !assign || n>SRD_MAX_MATCHES)return;
    lo=*(DWORD*)row;hi=*(DWORD*)(row+4);
    for(i=0;i<n;i++){
        SRD_MATCH *m=&g_srd_matches[i];
        if(m->owner_tag==hi && rd32le(m->info+4)==lo){
            if(found!=SRD_MAX_MATCHES)return; /* ambiguous identity */
            found=i;
        }
    }
    if(found==SRD_MAX_MATCHES || !loc_is_dedicated(&g_srd_matches[found]))return;
    if(bm2_missing(*(WCHAR16**)(row+0x128)) &&
       bm2_text(map,g_srd_matches[found].map_name,32))assign(row+0x128,map);
    if(bm2_missing(*(WCHAR16**)(row+0x12C)) &&
       bm2_text(mode,g_srd_matches[found].game_type,24))assign(row+0x12C,mode);
}
