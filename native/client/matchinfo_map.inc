/* CI14: read the native session's selected map, only while MATCH INFO refreshes.
 * Pure reads under the existing network lock. No resource loading or refcounts.
 * See CI14-DEVELOPMENT.md for retail evidence and deliberately bounded limits.
 */
#include "matchinfo_map_signatures.inc"
static DWORD g_mi_map_ready;
static int mi_map_signatures(DWORD base){
 DWORD i,j;BYTE expected[32];
 for(i=0;i<sizeof(mi_map_sig)/sizeof(mi_map_sig[0]);i++){
  for(j=0;j<mi_map_sig[i].size;j++)expected[j]=mi_map_sig[i].bytes[j];
  for(j=0;j+4<=mi_map_sig[i].size;j++)if(mi_map_sig[i].relocations&(1UL<<j))*(DWORD*)(expected+j)+=base-0x400000UL;
  if(!guide72_signature(base+mi_map_sig[i].rva,expected,mi_map_sig[i].size))return 0;
 }
 return 1;
}
/* Null native strings are empty. Reject unreadable/unterminated path parts. */
static int mi_map_ascii(char *out,DWORD p){
 DWORD i;out[0]=0;if(!p)return 1;
 for(i=0;i<260;i++){
  if(p>0xffffffffUL-i||!guide72_range(p+i,1,0))return 0;
  out[i]=*(const char*)(ULONG_PTR)(p+i);if(!out[i])return 1;
 }
 out[0]=0;return 0;
}
static int mi_map_path(const char *selected,const char *a,const char *b,const char *c){
 DWORD i=0,j=0,k;const char *parts[3];int blank=1;
 for(k=0;c[k];k++)if(c[k]!=' '&&c[k]!='\t'){blank=0;break;}
 parts[0]=a;parts[1]=b;parts[2]=c;
 for(k=0;k<(blank?2UL:3UL);k++){
  if(k){if(i>=259||selected[i++]!=':')return 0;}
  for(j=0;parts[k][j];j++)if(i>=259||selected[i++]!=parts[k][j])return 0;
 }
 return !selected[i];
}
static void mi_map_capture(DWORD base,WORD *out,DWORD cap){
 DWORD game,vt,selected,refs,n,i,h,slot,obj,label,match=0;
 char key[260],a[260],b[260],c[260];
 out[0]=0;if(!g_mi_map_ready||cap<2)return;
 ((MI_ROSTER_LOCK)(ULONG_PTR)(base+0x231550))();
 if(!guide72_range(base+0x153e588,4,0)||mi_roster_u32(base+0x153e588)!=7)goto done;
 if(!guide72_range(base+0xe7905c,4,0))goto done;
 game=mi_roster_u32(base+0xe7905c);
 if(!game||!guide72_range(game,0x40,0))goto done;
 vt=mi_roster_u32(game);
 if(vt!=base+0xb486b4&&vt!=base+0xb489a4&&vt!=base+0xb48c84)goto done;
 if(!guide72_range(base+0x153f4f0,4,0))goto done;
 selected=mi_roster_u32(base+0x153f4f0);
 if(!selected||!mi_map_ascii(key,selected)||!key[0])goto done;
 refs=mi_roster_u32(game+0x24);n=mi_roster_u32(game+0x28);
 if(!refs||!n||n>64||!guide72_range(refs,n*4,0))goto done;
 for(i=0;i<n;i++){
  h=mi_roster_u32(refs+i*4);slot=base+0xde8cf0+(h&65535UL)*8;
  if(!guide72_range(slot,8,0)||mi_roster_u32(slot+4)!=h)continue;
  obj=mi_roster_u32(slot);
  if(!obj||!guide72_range(obj,0x38,0)||mi_roster_u32(obj)!=base+0xb21a54)continue;
  if(!mi_map_ascii(a,mi_roster_u32(obj+0x2c))||!mi_map_ascii(b,mi_roster_u32(obj+0x30))||!mi_map_ascii(c,mi_roster_u32(obj+0x34)))continue;
  if(!mi_map_path(key,a,b,c))continue;
  /* Multiple matching resources are ambiguous; do not choose an arbitrary name. */
  if(match){out[0]=0;goto done;}match=1;
  label=mi_roster_u32(obj+0x24)^0xaaaaaaaaUL;
  mi_roster_text(out,cap,label);
 }
done:
 ((MI_ROSTER_LOCK)(ULONG_PTR)(base+0x231560))();
}
