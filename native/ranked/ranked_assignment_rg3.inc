/* Immutable controller-supplied roster, loaded before any bind/advertise.
 * RG3|32 lowercase run hex|D or R|16 uppercase UID:team,...
 * D is explicitly a two-account diagnostic; R requires eight, four per side.
 * This is local trusted controller configuration, NOT an OAuth credential or
 * signed queue assignment. Existing A2 proof verification is still required.
 */
static DWORD g_rg3_count,g_rg3_team[16],g_rg3_diagnostic;
static ULONGLONG g_rg3_uid[16];
static char g_rg3_run[33];
static DWORD rg3_hex(BYTE c,DWORD lower){
 if(c>='0'&&c<='9')return c-'0';
 if(lower&&c>='a'&&c<='f')return c-'a'+10;
 if(!lower&&c>='A'&&c<='F')return c-'A'+10;
 return 16;
}
static DWORD CDECL rg3_parse(const char*s,DWORD n,DWORD tag){
 DWORD i,j,k,count,team[16],totals[2]={0,0},v,run_tag=0,pos;
 ULONGLONG ids[16],id;
 /* No partial publication, fallback, or in-process roster replacement. */
 if(g_rg3_count||!s||n<76||n>342)return 0;
 if(s[0]!='R'||s[1]!='G'||s[2]!='3'||s[3]!='|'||s[36]!='|'||s[38]!='|')return 0;
 count=s[37]=='D'?2:s[37]=='P'?4:s[37]=='R'?8:s[37]=='F'?10:s[37]=='6'?12:s[37]=='7'?14:s[37]=='8'?16:0;
 if(!count||n!=38+19*count)return 0;
 for(i=0;i<32;i++){
  v=rg3_hex((BYTE)s[4+i],1);if(v>15)return 0;
  if(i<8)run_tag=(run_tag<<4)|v;
 }
 if((0x70000000UL|(run_tag&0x0fffffffUL))!=tag)return 0;
 for(i=0;i<count;i++){
  pos=39+19*i;id=0;
  for(j=0;j<16;j++){v=rg3_hex((BYTE)s[pos+j],0);if(v>15)return 0;id=(id<<4)|v;}
  if((DWORD)(id>>32)!=0x53485255UL||(DWORD)id<0x20000000UL||(DWORD)id>=0x60000000UL)return 0;
  for(k=0;k<i;k++)if(ids[k]==id)return 0;
  if(s[pos+16]!=':'||(s[pos+17]!='0'&&s[pos+17]!='1')||
     (i+1<count&&s[pos+18]!=','))return 0;
  ids[i]=id;team[i]=s[pos+17]-'0';totals[team[i]]++;
 }
 if(totals[0]!=count/2||totals[1]!=count/2)return 0;
 for(i=0;i<count;i++){g_rg3_uid[i]=ids[i];g_rg3_team[i]=team[i];}
 for(i=0;i<32;i++)g_rg3_run[i]=s[4+i];g_rg3_run[32]=0;
 g_rg3_diagnostic=count==2;g_rg3_count=count;return 1;
}
static DWORD rg3_uid_index(ULONGLONG uid){
 DWORD i;for(i=0;i<g_rg3_count;i++)if(g_rg3_uid[i]==uid)return i;
 return 16;
}
