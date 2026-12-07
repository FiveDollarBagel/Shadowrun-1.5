#include <stdio.h>
#include <string.h>
#include <stdlib.h>
typedef unsigned int DWORD;
typedef unsigned short WORD;
typedef unsigned char BYTE;
static int kbm9_ci_eq(const char *a,const char *b){
 DWORD i=0;char x,y;
 do{x=a[i];y=b[i];if(x>='a'&&x<='z')x-=32;if(y>='a'&&y<='z')y-=32;
  if(x!=y)return 0;++i;}while(x);return 1;
}
static DWORD kbm9_parse_key(const char *s){
 DWORD i,v=0,n=0;
 static const struct {const char *name;DWORD key;} extra[]={
  {"Mouse4",0x05},{"Mouse5",0x06},{"M4",0x05},{"M5",0x06},
  {"XButton1",0x05},{"XButton2",0x06},
  {"Space",0x20},{"Tab",0x09},{"Backspace",0x08},
  {"Insert",0x2d},{"Delete",0x2e},{"Home",0x24},{"End",0x23},
  {"PageUp",0x21},{"PageDown",0x22},{"Up",0x26},{"Down",0x28},{"Left",0x25},{"Right",0x27},
  {"Numpad0",0x60},{"Numpad1",0x61},{"Numpad2",0x62},{"Numpad3",0x63},{"Numpad4",0x64},
  {"Numpad5",0x65},{"Numpad6",0x66},{"Numpad7",0x67},{"Numpad8",0x68},{"Numpad9",0x69},
  {"Minus",0xbd},{"Equals",0xbb},{"Comma",0xbc},{"Period",0xbe},
  {"Slash",0xbf},{"Semicolon",0xba},{"Quote",0xde},{"Backslash",0xdc},
  {"LeftBracket",0xdb},{"RightBracket",0xdd},{"Tilde",0xc0}
 };
 if(!s||!s[0])return 0;
 if(kbm9_ci_eq(s,"None")||kbm9_ci_eq(s,"Unbound")||kbm9_ci_eq(s,"Disabled")||kbm9_ci_eq(s,"0"))return 0;
 if(!s[1]){
  if(s[0]>='A'&&s[0]<='Z')return (DWORD)s[0];
  if(s[0]>='a'&&s[0]<='z')return (DWORD)(s[0]-32);
  if(s[0]>='1'&&s[0]<='9')return (DWORD)s[0];
 }
 if(s[0]=='F'||s[0]=='f'){
  for(i=1;s[i];++i){if(s[i]<'0'||s[i]>'9'||i>=3)return 0xffffffffUL;n=n*10+s[i]-'0';}
  if(i>1&&n>=1&&n<=24)return 111+n;
 }
 for(i=0;i<sizeof(extra)/sizeof(extra[0]);++i)if(kbm9_ci_eq(s,extra[i].name))return extra[i].key;
 /* Backwards compatibility: existing 112..119 values remain F1..F8. */
 for(i=0;s[i];++i){if(s[i]<'0'||s[i]>'9'||i>=3)return 0xffffffffUL;v=v*10+s[i]-'0';}
 return i>1?v:0xffffffffUL;
}
static int kbm2_valid_key(DWORD v){
 return !v||(v>='A'&&v<='Z')||(v>='0'&&v<='9')||
  (v>=112&&v<=119)||(v>=122&&v<=135)||
  (v>=0x60&&v<=0x69)||v==0x05||v==0x06||v==0x20||v==0x09||v==0x08||
  (v>=0x21&&v<=0x28)||v==0x2d||v==0x2e||(v>=0xba&&v<=0xc0)||
  (v>=0xdb&&v<=0xde);
}

static void kbm9_key_label(DWORD v,WORD *label){
 DWORD i=0,n,j;const char *name=0;
 if(!v){label[0]=0;return;}
 if((v>='A'&&v<='Z')||(v>='0'&&v<='9')){label[0]=(WORD)v;label[1]=0;return;}
 if((v>=112&&v<=119)||(v>=122&&v<=135)){
  n=v-111;label[i++]='F';if(n>=10)label[i++]=(WORD)('0'+n/10);
  label[i++]=(WORD)('0'+n%10);label[i]=0;return;
 }
 if(v>=0x60&&v<=0x69){label[0]='N';label[1]='P';label[2]=(WORD)('0'+v-0x60);label[3]=0;return;}
 switch(v){
  case 0x05:name="M4";break;case 0x06:name="M5";break;
  case 0x20:name="SPC";break;case 0x09:name="TAB";break;
  case 0x08:name="BKSP";break;case 0x2d:name="INS";break;case 0x2e:name="DEL";break;
  case 0x24:name="HOME";break;case 0x23:name="END";break;
  case 0x21:name="PGUP";break;case 0x22:name="PGDN";break;
  case 0x26:name="UP";break;case 0x28:name="DN";break;
  case 0x25:name="LT";break;case 0x27:name="RT";break;
  case 0xbd:name="-";break;case 0xbb:name="=";break;
  case 0xbc:name=",";break;case 0xbe:name=".";break;
  case 0xbf:name="/";break;case 0xba:name=";";break;
  case 0xde:name="'";break;case 0xdc:name="\\";break;
  case 0xdb:name="[";break;case 0xdd:name="]";break;case 0xc0:name="`";break;
 }
 if(!name){label[0]='?';label[1]=0;return;}
 for(j=0;name[j]&&j<14;++j)label[j]=(WORD)(BYTE)name[j];label[j]=0;
}

int main(void){
 struct Pair {const char*s; DWORD vk;} p[]={
 {"F1",112},{"F8",119},{"F11",122},{"F24",135},{"F9",120},{"F10",121},
 {"q",81},{"W",87},{"1",49},{"Mouse4",5},{"mouse5",6},
 {"Numpad3",99},{"Space",32},{"None",0},{"Unbound",0},{"112",112},
 {"Q8",0xffffffffU},{"Ctrl+Q",0xffffffffU},{"-",0xffffffffU}
 };
 for(unsigned i=0;i<sizeof(p)/sizeof(p[0]);i++){
  DWORD n=kbm9_parse_key(p[i].s);
  if(n!=p[i].vk){fprintf(stderr,"FAIL parse '%s': %u != %u\n",p[i].s,n,p[i].vk);return 1;}
  if(n!=0xffffffffU && (n==120||n==121 ? kbm2_valid_key(n): !kbm2_valid_key(n))){fprintf(stderr,"FAIL validate '%s'\n",p[i].s);return 1;}
  if(n && n!=0xffffffffU && n!=120 && n!=121){
   WORD label[16];char b[16]={0};kbm9_key_label(n,label);
   for(unsigned j=0;j<15&&label[j];j++)b[j]=(char)label[j];
   printf("%-9s -> vk=%3u label=%s\n",p[i].s,n,b);
  }
 }
 printf("KBM9 19 parse/validation tests PASS\n");return 0;
}
