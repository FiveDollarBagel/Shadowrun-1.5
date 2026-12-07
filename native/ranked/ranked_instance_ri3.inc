/* RI3 diagnostic DLL only. Never install on the public server or clients. */
#include "ranked_assignment_rg3.inc"
static __declspec(noinline) DWORD ri3_parse_tag(const char*s,DWORD n){
 DWORD value=0,i,c;
 if(!s||n!=8)return 0;
 for(i=0;i<8;i++){
  c=(BYTE)s[i];
  if(c>='0'&&c<='9')c-='0';
  else if(c>='A'&&c<='F')c=c-'A'+10;
  else return 0;
  value=(value<<4)|c;
 }
 return value>=0x70000000UL&&value<0x80000000UL?value:0;
}
static __declspec(noinline) int ri3_dedicated_command(const char*s){
 DWORD i,j;const char*word="-dedicated";
 if(!s)return 0;
 for(i=0;s[i];i++)if(i==0||s[i-1]==' '||s[i-1]=='\t'){
  for(j=0;word[j]&&s[i+j]&&ascii_ci_eq_char(s[i+j],word[j]);j++){}
  if(!word[j]&&(!s[i+j]||s[i+j]==' '||s[i+j]=='\t'))return 1;
 }
 return 0;
}
static WORD g_rq5_game_port=11000;
static __declspec(noinline) WORD rq5_parse_port(const char*s,DWORD n){
 if(!n)return 11000; /* Legacy diagnostic fixture default. */
 if(n!=5||s[0]!='1'||(s[1]!='1'&&s[1]!='2')||s[2]!='0'||s[3]!='0'||s[4]!='0')return 0;
 return s[1]=='1'?11000:12000;
}
static volatile DWORD g_rg3_load_lock;
static DWORD ri3_instance_tag(void){
 typedef DWORD(STDCALL*ENV)(const char*,char*,DWORD);
 typedef const char*(STDCALL*CMD)(void);
 typedef void(STDCALL*EXIT)(DWORD);
 HMODULE k;ENV env;CMD cmd;EXIT quit;char text[16],assignment[343];DWORD n,tag;
 if(g_local_instance_tag&&g_rg3_count)return g_local_instance_tag;
 while(__sync_lock_test_and_set(&g_rg3_load_lock,1)){__asm__ __volatile__("pause");}
 if(g_local_instance_tag&&g_rg3_count){__sync_lock_release(&g_rg3_load_lock);return g_local_instance_tag;}
 if(!pGetProcAddress)init_kernel();k=find_module("kernel32.dll");
 env=k&&pGetProcAddress?(ENV)pGetProcAddress(k,"GetEnvironmentVariableA"):0;
 cmd=k&&pGetProcAddress?(CMD)pGetProcAddress(k,"GetCommandLineA"):0;
 quit=k&&pGetProcAddress?(EXIT)pGetProcAddress(k,"ExitProcess"):0;
 n=env?env("SHADOWRUN_RI3_TAG",text,sizeof(text)):0;tag=ri3_parse_tag(text,n);
 if(tag&&cmd&&ri3_dedicated_command(cmd())){
  n=env("SHADOWRUN_RG3_ASSIGNMENT",assignment,sizeof(assignment));
  if(n<sizeof(assignment)&&rg3_parse(assignment,n,tag)){
   n=env("SHADOWRUN_RQ5_PORT",text,sizeof(text));
   g_rq5_game_port=rq5_parse_port(text,n);
   if(!g_rq5_game_port){g_rg3_count=0;if(quit)quit(0xE305);__asm__ __volatile__("int $0x29"::"c"(7));return 0;}
   g_local_instance_tag=tag;
   __sync_lock_release(&g_rg3_load_lock);
   append_line(g_rg3_diagnostic?"RG3 ASSIGNMENT loaded diagnostic 2-player roster":"RG3 ASSIGNMENT loaded ranked roster");
   return tag;
  }
 }
 append_line("RG3 missing/invalid assignment, instance tag, or dedicated command; refusing startup");
 if(quit)quit(0xE303);__asm__ __volatile__("int $0x29"::"c"(7));return 0;
}
static __declspec(noinline) int ri3_remap_address(const void*address,INT len,SOCKADDR_IN*out){
 const SOCKADDR_IN*in=(const SOCKADDR_IN*)address;WORD p;
 if(!in||!out||len<(INT)sizeof(*in)||in->sin_family!=2)return 0;
 p=(WORD)((in->sin_port>>8)|(in->sin_port<<8));
 if(p!=1000&&p!=1010)return 0;
 memcpy(out,in,sizeof(*out));p=(WORD)(g_rq5_game_port+p-1000);
 out->sin_port=(WORD)((p>>8)|(p<<8));return 1;
}
static __declspec(noinline) int ri3_is_game_port(WORD p){return p==g_rq5_game_port;}
static __declspec(noinline) int ri3_allowed_uid(ULONGLONG uid){
 return rg3_uid_index(uid)<g_rg3_count;
}
