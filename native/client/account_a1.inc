/* A3 HTTPS client. No network/threads from DllMain or render hooks.
 * Fixed public origin, default Windows certificate validation, no HTTP fallback.
 * The client supplies only opaque secrets; account ID/name come from the service.
 */
typedef HANDLE (STDCALL *A1_OPEN)(const WORD*,DWORD,const WORD*,const WORD*,DWORD);
typedef HANDLE (STDCALL *A1_CONNECT)(HANDLE,const WORD*,WORD,DWORD);
typedef HANDLE (STDCALL *A1_REQUEST)(HANDLE,const WORD*,const WORD*,const WORD*,const WORD*,const WORD**,DWORD);
typedef BOOL (STDCALL *A1_OPTION)(HANDLE,DWORD,void*,DWORD);
typedef BOOL (STDCALL *A1_TIMEOUT)(HANDLE,int,int,int,int);
typedef BOOL (STDCALL *A1_SEND)(HANDLE,const WORD*,DWORD,void*,DWORD,DWORD,ULONG_PTR);
typedef BOOL (STDCALL *A1_RECEIVE)(HANDLE,void*);
typedef BOOL (STDCALL *A1_HEADERS)(HANDLE,DWORD,const WORD*,void*,DWORD*,DWORD*);
typedef BOOL (STDCALL *A1_READ)(HANDLE,void*,DWORD,DWORD*);
typedef DWORD (STDCALL *A1_ENV)(const char*,char*,DWORD);
typedef BOOL (STDCALL *A1_SETENV)(const char*,const char*);
typedef HANDLE (STDCALL *A1_MUTEX)(void*,BOOL,const WORD*);
typedef void (STDCALL *A1_EXIT)(DWORD);
typedef LONG (STDCALL *A1_RANDOM)(HANDLE,BYTE*,DWORD,DWORD);
static A1_RANDOM a1_random;
typedef int (STDCALL *A1_BOX)(HANDLE,const WORD*,const WORD*,UINT);
static A1_OPEN a1_open;static A1_CONNECT a1_connect;static A1_REQUEST a1_request;
static A1_OPTION a1_option;static A1_TIMEOUT a1_timeout;static A1_SEND a1_send;
static A1_RECEIVE a1_receive;static A1_HEADERS a1_headers;static A1_READ a1_read;
static PFN_CloseHandle a1_close,a1_http_close;static A1_ENV a1_env;static A1_SETENV a1_setenv;
static A1_MUTEX a1_mutex;static A1_EXIT a1_exit;static A1_BOX a1_box;
static volatile LONG g_a1_state;static HANDLE g_a1_mutex;
static DWORD g_a1_tag,g_a1_started;static char g_a1_name[33],g_a1_proof[65];
static PFN_GetTickCount a1_tick;static PFN_GetLastError a1_error;
static PFN_Sleep a1_sleep;static PFN_CreateThread a1_thread;
static LONG a1_cas(volatile LONG*p,LONG expected,LONG value){
 LONG old;__asm__ __volatile__("lock cmpxchgl %2,%1":"=a"(old),"+m"(*p):"r"(value),"0"(expected):"memory","cc");return old;
}
static int a1_load(void){HMODULE k,w,u,b;
 if(!pGetProcAddress&&!init_kernel())return 0;k=find_module("kernel32.dll");
 if(!k||!pLoadLibraryA||!pGetProcAddress)return 0;
 a1_env=(A1_ENV)pGetProcAddress(k,"GetEnvironmentVariableA");a1_setenv=(A1_SETENV)pGetProcAddress(k,"SetEnvironmentVariableA");
 a1_mutex=(A1_MUTEX)pGetProcAddress(k,"CreateMutexW");a1_exit=(A1_EXIT)pGetProcAddress(k,"ExitProcess");
 a1_close=(PFN_CloseHandle)pGetProcAddress(k,"CloseHandle");a1_tick=(PFN_GetTickCount)pGetProcAddress(k,"GetTickCount");
 a1_error=(PFN_GetLastError)pGetProcAddress(k,"GetLastError");a1_sleep=(PFN_Sleep)pGetProcAddress(k,"Sleep");
 a1_thread=(PFN_CreateThread)pGetProcAddress(k,"CreateThread");
 u=pLoadLibraryA("user32.dll");a1_box=u?(A1_BOX)pGetProcAddress(u,"MessageBoxW"):0;
 b=pLoadLibraryA("bcrypt.dll");a1_random=b?(A1_RANDOM)pGetProcAddress(b,"BCryptGenRandom"):0;
 w=pLoadLibraryA("winhttp.dll");if(!w)return 0;
 a1_open=(A1_OPEN)pGetProcAddress(w,"WinHttpOpen");a1_connect=(A1_CONNECT)pGetProcAddress(w,"WinHttpConnect");
 a1_request=(A1_REQUEST)pGetProcAddress(w,"WinHttpOpenRequest");a1_option=(A1_OPTION)pGetProcAddress(w,"WinHttpSetOption");
 a1_timeout=(A1_TIMEOUT)pGetProcAddress(w,"WinHttpSetTimeouts");a1_send=(A1_SEND)pGetProcAddress(w,"WinHttpSendRequest");
 a1_receive=(A1_RECEIVE)pGetProcAddress(w,"WinHttpReceiveResponse");a1_headers=(A1_HEADERS)pGetProcAddress(w,"WinHttpQueryHeaders");
 a1_read=(A1_READ)pGetProcAddress(w,"WinHttpReadData");a1_http_close=(PFN_CloseHandle)pGetProcAddress(w,"WinHttpCloseHandle");
 return a1_random&&a1_env&&a1_setenv&&a1_mutex&&a1_exit&&a1_close&&a1_tick&&a1_error&&a1_sleep&&a1_thread&&
 a1_open&&a1_connect&&a1_request&&a1_option&&a1_timeout&&a1_send&&a1_receive&&a1_headers&&a1_read&&a1_http_close;
}
static int a1_hex(const char*s){DWORD i;for(i=0;i<64;i++)if(!((s[i]>='0'&&s[i]<='9')||(s[i]>='A'&&s[i]<='F')))return 0;return s[64]==0;}
static void a1_wipe(void*p,DWORD n){volatile BYTE*b=(volatile BYTE*)p;while(n--)*b++=0;}
/* Returns HTTP status, zero for transport/protocol errors. Never redirects or
 * uses Windows credentials/cookies; fixed-size bounded response. */
static DWORD a1_post(const WORD*path,const char*body,DWORD size,BYTE*out,DWORD cap,DWORD*length){
 HANDLE s=0,c=0,r=0;DWORD status=0,n=4,got=0,total=0,v=0;*length=0;
 s=a1_open(L"ShadowrunRE-A3",1,0,0,0);if(!s)goto done;
 if(!a1_timeout(s,5000,5000,5000,5000))goto done;
 c=a1_connect(s,L"auth.example.invalid",443,0);if(!c)goto done;
 r=a1_request(c,L"POST",path,0,0,0,0x00800000UL) /* WINHTTP_FLAG_SECURE */;if(!r)goto done;
 if(!a1_option(r,88,&v,4))goto done;v=5;if(!a1_option(r,63,&v,4))goto done;
 if(!a1_send(r,L"Content-Type: application/octet-stream\r\n",(DWORD)-1,(void*)body,size,size,0)||!a1_receive(r,0))goto done;
 if(!a1_headers(r,19|0x20000000UL,0,&status,&n,0)){status=0;goto done;}
 if(status!=200)goto done;
 while(total<cap){if(!a1_read(r,out+total,cap-total,&got)||got>cap-total){status=0;goto done;}if(!got)break;total+=got;}
 if(total==cap){status=0;goto done;}*length=total;
done:if(r)a1_http_close(r);if(c)a1_http_close(c);if(s)a1_http_close(s);return status;
}
static int a1_parse(const BYTE*p,DWORD n){DWORD tag,i;
 if(n!=48||p[0]!='S'||p[1]!='R'||p[2]!='A'||p[3]!='1')return 0;
 tag=(DWORD)p[4]|((DWORD)p[5]<<8)|((DWORD)p[6]<<16)|((DWORD)p[7]<<24);
 if(tag<0x20000000UL||tag>=0x60000000UL||p[8]!=180||p[9]||p[10]||p[11])return 0;
 for(i=0;i<33&&p[12+i];i++)if(p[12+i]<0x20||p[12+i]>0x7e)return 0;
 if(i<1||i>32||p[12]==' ')return 0;
 if(p[11+i]==' ')return 0;
 for(DWORD j=12+i;j<48;j++)if(p[j])return 0;
 for(DWORD j=0;j<=i;j++)g_a1_name[j]=(char)p[12+j];g_a1_tag=tag;return 1;
}
__attribute__((noreturn)) static void a1_fail(const WORD*message){
 a1_cas(&g_a1_state,1,-1);a1_cas(&g_a1_state,2,-1);
 append_line("A3 access denied; no account secrets logged");
 if(a1_box)a1_box(0,message,L"Shadowrun RE - Sign in required",0x10);
 if(a1_exit)a1_exit(1);
 __asm__ __volatile__("int $0x29"::"c"(7));__builtin_unreachable();
}
__attribute__((noreturn)) static void a1_expired(void){append_line("A3 game session ended: login service unavailable or session replaced");a1_exit(0xa101);__builtin_unreachable();}
static DWORD STDCALL a1_worker(void*unused){DWORD last=g_a1_started,status,n,started;BYTE response[8];(void)unused;
 for(;;){a1_sleep(20000);started=a1_tick();if((DWORD)(started-last)>=150000)a1_expired();status=a1_post(L"/v1/game/heartbeat",g_a1_proof,64,response,sizeof(response),&n);
  if(status==200&&n==2&&response[0]=='O'&&response[1]=='K')last=started;
  else if(status==401||status==403||status==409)a1_expired();
  if((DWORD)(a1_tick()-last)>=150000)a1_expired();
 }
}
static void a1_ensure(void){LONG old;char ticket[65],body[130];BYTE response[49];DWORD n,status,i;HANDLE worker;
 if(g_a1_state==2)return;old=a1_cas(&g_a1_state,0,1);
 if(old!=0){while(g_a1_state==1){if(pSleep)pSleep(1);}if(g_a1_state==2)return;a1_fail(L"Authentication did not complete. Use the Shadowrun RE launcher to start the game.");}
 if(!a1_load())a1_fail(L"Windows login components could not be loaded. Please restart through the Shadowrun RE launcher.");
 g_a1_mutex=a1_mutex(0,0,L"Global\\ShadowrunRE.PlayerClient.A1");
 if(!g_a1_mutex||a1_error()==183)a1_fail(L"Shadowrun is already running. Close the other instance before launching again.");
 n=a1_env("SHADOWRUN_GAME_TICKET",ticket,sizeof(ticket));
 if(n!=64||!a1_hex(ticket))a1_fail(L"Sign in with Discord and press Play in the Shadowrun RE launcher.");
 n=a1_env("SHADOWRUN_GAME_PROOF",g_a1_proof,sizeof(g_a1_proof));
 if(n!=64||!a1_hex(g_a1_proof))a1_fail(L"The launcher login ticket is missing. Restart through the Shadowrun RE launcher.");
 a1_setenv("SHADOWRUN_GAME_TICKET",0);a1_setenv("SHADOWRUN_GAME_PROOF",0);
 for(i=0;i<64;i++){body[i]=ticket[i];body[i+65]=g_a1_proof[i];}body[64]='\n';body[129]=0;a1_wipe(ticket,sizeof(ticket));
 // At most one retry, same proof: response loss never creates a second lease.
 g_a1_started=a1_tick();status=a1_post(L"/v1/game/redeem",body,129,response,sizeof(response),&n);
 if(!status)status=a1_post(L"/v1/game/redeem",body,129,response,sizeof(response),&n);
 a1_wipe(body,sizeof(body));
 if(status!=200||!a1_parse(response,n))a1_fail(L"Game login could not be verified. Check your internet connection, then sign in again in the launcher.");
 if((DWORD)(a1_tick()-g_a1_started)>=150000)a1_expired();
 worker=a1_thread(0,0,a1_worker,0,0,0);if(!worker)a1_fail(L"The game login monitor could not start. Please restart Shadowrun.");a1_close(worker);
 append_line("A3 authenticated Discord identity installed; HTTPS auth.example.invalid");
 a1_cas(&g_a1_state,1,2);
}

/* A permanent account ID must not make new matches reuse old session keys.
 * Preserve the existing SR prefix; the remaining 48 SID bits, nonce and key
 * are generated afresh by Windows for every newly created local session.
 * Directory/relay owner tags and remote session-preservation remain untouched.
 */
static void a1_session_material(BYTE*nonce,BYTE*sid,BYTE*key){BYTE random[32];DWORD i;
 if(!a1_random||a1_random(0,random,sizeof(random),2)!=0)a1_fail(L"Windows could not create a fresh game session. Please restart Shadowrun.");
 for(i=0;i<8;i++){nonce[i]=random[i];sid[i]=random[i+8];}
 sid[0]='S';sid[1]='R';for(i=0;i<16;i++)key[i]=random[i+16];a1_wipe(random,sizeof(random));
}
