#ifndef PACKAGE_MANIFEST_H
#define PACKAGE_MANIFEST_H
#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#define MAX_PAYLOAD (256u*1024u*1024u)
typedef struct {char hash[65];uint64_t size;} PackageInfo;
/* Deliberately small format: fixed host and hash-derived immutable path, no supplied URL. */
static int parse_manifest(const char *s,size_t len,PackageInfo *p){
 const char prefix[]="SHADOWRUN-LAUNCHER-1\n";
 if(len<sizeof(prefix)-1+64+3 || len>128 || memchr(s,0,len) || memcmp(s,prefix,sizeof(prefix)-1))return 0;
 size_t at=sizeof(prefix)-1;
 for(int i=0;i<64;i++){char c=s[at+i];if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return 0;p->hash[i]=c;}p->hash[64]=0;at+=64;
 if(s[at++]!='\n')return 0;
 uint64_t size=0;size_t digits=0;
 while(at<len && s[at]>='0' && s[at]<='9'){if(++digits>9)return 0;size=size*10+(s[at++]-'0');}
 if(!digits || size<1024 || size>MAX_PAYLOAD || at+1!=len || s[at]!='\n')return 0;
 p->size=size;return 1;
}
#endif
