/* PMN1: preserve the authenticated username (up to 32 ASCII bytes) and
 * reconstruct the full default title despite the legacy 19-character reply.
 * Registration +160 / reply +152: 'PN', username length, username[19..31].
 * Dedicated metadata has priority; custom names and unmarked peers keep the
 * legacy behavior. Packet sizes, session identities and routing are unchanged.
 */
EXPORT DWORD STDCALL XUserGetName(DWORD idx,CHAR*out,DWORD len);
static int pmn1_default(const char *s){
 const char *old="My Shadowrun Server";DWORD i=0;
 if(!s||!s[0])return 1;
 while(old[i]&&s[i]==old[i])i++;
 return !old[i]&&!s[i];
}
static DWORD pmn1_length(const char *s){
 DWORD n=0;if(!s)return 0;
 while(n<33&&s[n]){if((BYTE)s[n]<32||(BYTE)s[n]>126)return 0;n++;}
 return n&&n<=32&&s[0]!=' '&&s[n-1]!=' '?n:0;
}
static void pmn1_title(char *out,const char *user,DWORD n){
 DWORD i;const char *suffix=" - Private Match";
 for(i=0;i<n;i++)out[i]=user[i];
 for(i=0;suffix[i];i++)out[n+i]=suffix[i];
 out[n+i]=0; /* max 32+16+1 = 49 bytes */
}
static void pmn1_encode(BYTE *pkt,const char *configured,const char *user){
 DWORD n,i;char title[64];
 if(!pmn1_default(configured)||(rd32le(pkt+12)&0x80000000UL))return;
 n=pmn1_length(user);if(!n)return;
 pmn1_title(title,user,n);str_copy_n((char*)pkt+96,title,32);
 mem_zero(pkt+160,16);pkt[160]='P';pkt[161]='N';pkt[162]=(BYTE)n;
 for(i=19;i<n;i++)pkt[163+i-19]=(BYTE)user[i];
}
static void pmn1_pack(BYTE *pkt,const char *configured){
 char user[33];if(!pmn1_default(configured))return;
 mem_zero(user,sizeof(user));
 if(!XUserGetName(0,user,sizeof(user)))pmn1_encode(pkt,configured,user);
}
static void pmn1_decode(SRD_MATCH *m,const BYTE *r){
 DWORD n,i;char user[33];const BYTE *ext=r+152;
 if((m->flags&0x80000000UL)||ext[0]!='P'||ext[1]!='N')return;
 n=ext[2];if(!n||n>32)return;
 for(i=0;i<n;i++)user[i]=(char)(i<19?r[92+i]:ext[3+i-19]);
 user[n]=0;
 if(pmn1_length(user)!=n)return;
 /* Reject malformed extension padding rather than synthesizing a title. */
 for(i=3+(n>19?n-19:0);i<16;i++)if(ext[i])return;
 pmn1_title(m->name,user,n);
}
