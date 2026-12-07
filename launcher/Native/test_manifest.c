#include "package_manifest.h"
#include <assert.h>
int main(void){PackageInfo p;char b[256];const char *hash="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
 snprintf(b,sizeof(b),"SHADOWRUN-LAUNCHER-1\n%s\n64000000\n",hash);assert(parse_manifest(b,strlen(b),&p));assert(p.size==64000000&&!strcmp(p.hash,hash));int count=1;
 for(size_t i=0;i<strlen(b);i++){assert(!parse_manifest(b,i,&p));count++;}
 char copy[256];strcpy(copy,b);copy[22]='z';assert(!parse_manifest(copy,strlen(copy),&p));count++;
 const char *bad[]={"0","1","1023","268435457","99999999999999","-1","1.0","64MB","","+64000000"};
 for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++){snprintf(copy,sizeof(copy),"SHADOWRUN-LAUNCHER-1\n%s\n%s\n",hash,bad[i]);assert(!parse_manifest(copy,strlen(copy),&p));count++;}
 strcpy(copy,b);strcat(copy,"extra");assert(!parse_manifest(copy,strlen(copy),&p));count++;
 strcpy(copy,b);copy[40]=0;assert(!parse_manifest(copy,strlen(b),&p));count++;
 for(size_t i=0;i<strlen(b);i++){memcpy(copy,b,strlen(b));copy[i]=0;assert(!parse_manifest(copy,strlen(b),&p));count++;}
 puts("PASS manifest accepts valid size/hash; rejects truncation, malformed hash, embedded NUL, out-of-range size and trailing data");printf("PASS %d parser checks\n",count);return 0;
}
