/* A2 dedicated-only server key. Provisioned in a root-owned environment file.
 * No credential is compiled into or distributed with either DLL. */
static DWORD g_a2_key_loaded;
static void a2_server_load(void){
 typedef DWORD(STDCALL*ENV)(const char*,char*,DWORD);
 typedef BOOL(STDCALL*SETENV)(const char*,const char*);
 typedef void(STDCALL*EXIT)(DWORD);
 HMODULE k;ENV env;SETENV clear;EXIT quit;char hex[65];DWORD n,i;int a,b;
 if(g_a2_key_loaded){g_host_protected=2;return;}
 if(!pGetProcAddress)init_kernel();k=find_module("kernel32.dll");
 env=k&&pGetProcAddress?(ENV)pGetProcAddress(k,"GetEnvironmentVariableA"):0;
 clear=k&&pGetProcAddress?(SETENV)pGetProcAddress(k,"SetEnvironmentVariableA"):0;
 quit=k&&pGetProcAddress?(EXIT)pGetProcAddress(k,"ExitProcess"):0;
 n=env?env("SHADOWRUN_ADMISSION_KEY",hex,sizeof(hex)):0;
 if(n!=64)goto fail;
 for(i=0;i<32;i++){
  a=hex[i*2];b=hex[i*2+1];
  a=a>='0'&&a<='9'?a-'0':a>='A'&&a<='F'?a-'A'+10:-1;
  b=b>='0'&&b<='9'?b-'0':b>='A'&&b<='F'?b-'A'+10:-1;
  if(a<0||b<0)goto fail;g_host_key[i]=(BYTE)((a<<4)|b);
 }
 if(clear)clear("SHADOWRUN_ADMISSION_KEY",0);
 host_wipe(hex,sizeof(hex));g_a2_key_loaded=1;g_host_protected=2;
 m109_atomic_line("A2d dedicated Discord admission enabled on DSG3; live grants protected from other-account endpoint collisions");return;
 fail:host_wipe(hex,sizeof(hex));host_wipe(g_host_key,sizeof(g_host_key));
 m109_atomic_line("A2 dedicated admission key missing or invalid; refusing startup");
 if(quit)quit(0xa201);__asm__ __volatile__("int $0x29"::"c"(7));
}
