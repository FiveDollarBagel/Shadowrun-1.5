/* RBW1: the verified BW4 selection policy, scoped to the native dedicated
 * host's fixed-bandwidth publisher. No timer, send-rate, history or roster
 * writes. Native publication and its high word remain untouched. */
EXPORT volatile DWORD rbw1_status[16] = {0x31574252UL,1,0,0};
/* magic, version, game base, install state (1 installed, 2 rejected),
 * entered, selected, fallback, selected target, descriptor, native tick,
 * original estimate, last reason; remaining words reserved. */
static __declspec(noinline) DWORD CDECL rbw1_select(DWORD history,DWORD descriptor){
 DWORD base=rbw1_status[2],owner=base+0x153E520UL;
 DWORD original=*(volatile DWORD*)(ULONG_PTR)(history+4),target,reason=0;
 __sync_fetch_and_add(&rbw1_status[4],1);
 if(!base)reason=1;
 else if(*(volatile BYTE*)(ULONG_PTR)(base+0x1542C0CUL)!=1)reason=2;
 else if(*(volatile DWORD*)(ULONG_PTR)(owner+0xE7CUL)!=1)reason=3;
 else if(!descriptor)reason=4;
 else if(descriptor!=*(volatile DWORD*)(ULONG_PTR)(owner+0xE00UL))reason=5;
 else if(descriptor!=*(volatile DWORD*)(ULONG_PTR)(owner+0xCA8UL))reason=6;
 else if(*(volatile BYTE*)(ULONG_PTR)(descriptor+0x1B1UL)!=1)reason=7;
 else {
  target=*(volatile DWORD*)(ULONG_PTR)(owner+0xE88UL);
  if(!target)reason=8;
  else {
   rbw1_status[7]=target;
   rbw1_status[8]=descriptor;
   rbw1_status[9]=*(volatile DWORD*)(ULONG_PTR)(owner+0x710UL);
   rbw1_status[10]=original;
   rbw1_status[11]=0;
   __sync_fetch_and_add(&rbw1_status[5],1);
   return target;
  }
 }
 rbw1_status[11]=reason;
 __sync_fetch_and_add(&rbw1_status[6],1);
 return original;
}
/* This replaces only CALL getter at 25C9E7. ESI is the publishing descriptor
 * and ECX is history. The original getter changes EAX only, including no
 * flag changes; preserve that ABI exactly around the C helper. */
EXPORT __declspec(naked) DWORD CDECL rbw1_getter(void){
 __asm {
  pushfd
  pushad
  push esi
  push ecx
  call rbw1_select
  add esp,8
  mov [esp+28],eax
  popad
  popfd
  ret
 }
}
static void rbw1_install(void){
 DWORD base=ct_title_base(),old,tmp,i;BYTE *site;
 static const BYTE call[5]={0xE8,0x34,0x51,0,0};
 static const BYTE getter[4]={0x8B,0x41,0x04,0xC3};
 if(rbw1_status[3])return;
 rbw1_status[3]=2;
 if(!base||!pVirtualProtect||!g_guide72_flush){append_line("RBW1 rejected: required startup API unavailable");return;}
 site=(BYTE*)(ULONG_PTR)(base+0x25C9E7UL);
 for(i=0;i<5;i++)if(site[i]!=call[i]){append_line("RBW1 rejected: publisher call differs");return;}
 for(i=0;i<4;i++)if(((BYTE*)(ULONG_PTR)(base+0x261B20UL))[i]!=getter[i]){append_line("RBW1 rejected: native getter differs");return;}
 if(!pVirtualProtect(site,5,0x40,&old)){append_line("RBW1 rejected: code protection failed");return;}
 rbw1_status[2]=base;
 *(DWORD*)(site+1)=(DWORD)(ULONG_PTR)rbw1_getter-(base+0x25C9E7UL+5);
 pVirtualProtect(site,5,old,&tmp);
 g_guide72_flush((HANDLE)(ULONG_PTR)0xffffffffUL,site,5);
 rbw1_status[3]=1;
 append_line("RBW1 installed: dedicated local host publishes native fixed bandwidth target; native history and other descriptors unchanged");
}
